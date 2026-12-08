"""Read HTTP captures made elsewhere: HAR files and Burp Suite "save items" XML.

Only the exchanges with the given origin become observations; the others are counted and left
out. Parameter *names* are kept, never their values: query strings are removed from stored URLs
and Set-Cookie values are replaced. Request headers (cookies, authorization) are not read into
any table. The capture file itself is kept unchanged as evidence, with whatever it contains.
"""

import base64
import binascii
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from zeroscope.core.observations import ImportDataError, Observations, WebResource
from zeroscope.parsers import curl
from zeroscope.parsers.gobuster import validate_url

MAX_ENTRIES = 10_000
MAX_BODY = 2 * 1024 * 1024
MAX_PARAMETERS = 60
METHOD = re.compile(r"[A-Z]{3,10}")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


@dataclass
class Capture:
    observations: Observations
    imported: int = 0
    other_origins: int = 0  # exchanges with another scheme, host or port
    unusable: int = 0  # no response, or one that could not be read


def _port(parts) -> int:
    return parts.port or {"http": 80, "https": 443}[parts.scheme]


def _matcher(origin: str, names: tuple[str, ...]):
    """Return a function from a captured URL to its URL on ``origin``, or None."""
    base = urlsplit(validate_url(origin))
    hosts = {base.hostname.lower(), *(name.strip().lower().rstrip(".") for name in names)}
    prefix = f"{base.scheme}://{base.netloc}"

    def match(url: str) -> str | None:
        try:
            parts = urlsplit(url)
            if parts.scheme != base.scheme or (parts.hostname or "").lower() not in hosts:
                return None
            if _port(parts) != _port(base):
                return None
        except (ValueError, KeyError):
            return None
        path = parts.path or "/"
        if any(character.isspace() or ord(character) < 32 for character in path):
            return None
        return prefix + path

    return match


def _names(pairs) -> tuple[str, ...]:
    found = dict.fromkeys(
        name for name in pairs if isinstance(name, str) and 0 < len(name) <= 80 and "\n" not in name
    )
    return tuple(found)[:MAX_PARAMETERS]


def _body_names(text: str, content_type: str) -> list[str]:
    """Parameter names of a request body: form encoding or the keys of a JSON object."""
    if not text or len(text) > MAX_BODY:
        return []
    if "json" in content_type or text.lstrip()[:1] == "{":
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            return []
        return list(document) if isinstance(document, dict) else []
    if "urlencoded" in content_type:
        try:
            return [name for name, _ in parse_qsl(text, keep_blank_values=True)]
        except ValueError:
            return []
    return []


def _headers(pairs) -> list[tuple[str, str]]:
    kept = []
    for name, value in pairs:
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if not HEADER_NAME.fullmatch(name):
            continue
        value = " ".join(value.split("\r\n"))[:4000]
        if name.lower() == "set-cookie":
            cookie, _, attributes = value.partition(";")
            value = cookie.split("=", 1)[0].strip() + "=<redacted>"
            value += f";{attributes}" if attributes else ""
        kept.append((name, value))
    return kept


def _query_names(url: str) -> list[str]:
    try:
        return [name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    except ValueError:
        return []


def _location(headers: list[tuple[str, str]]) -> str | None:
    return next((value for name, value in headers if name.lower() == "location"), None)


def _content_type(headers: list[tuple[str, str]]) -> str | None:
    return next((value for name, value in headers if name.lower() == "content-type"), None)


def parse_har(data: bytes, origin: str, names: tuple[str, ...] = ()) -> Capture:
    try:
        entries = json.loads(data.decode("utf-8-sig"))["log"]["entries"]
        if not isinstance(entries, list):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ImportDataError("Not a HAR file (log.entries is missing or unreadable).") from exc
    if len(entries) > MAX_ENTRIES:
        raise ImportDataError(f"HAR has more than {MAX_ENTRIES} entries; export a smaller one.")
    match = _matcher(origin, names)
    result = Capture(Observations())
    for entry in entries:
        try:
            request, response = entry["request"], entry["response"]
            raw = request["url"]
            url = match(raw)
            if url is None:
                result.other_origins += 1
                continue
            status = int(response["status"])
            method = str(request["method"]).upper()
            if not 100 <= status <= 599 or not METHOD.fullmatch(method):
                result.unusable += 1
                continue
            headers = _headers(
                (item.get("name"), item.get("value")) for item in response.get("headers") or []
            )
            content = response.get("content") or {}
            text = content.get("text")
            body = None
            if isinstance(text, str):
                if content.get("encoding") == "base64":
                    body = base64.b64decode(text)[:MAX_BODY]
                else:
                    body = text.encode("utf-8", errors="replace")[:MAX_BODY]
            post = request.get("postData") or {}
            parameters = _query_names(raw)
            parameters += [item.get("name") for item in post.get("params") or []]
            parameters += _body_names(
                post.get("text") or "", str(post.get("mimeType") or "").lower()
            )
        except (KeyError, TypeError, ValueError, AttributeError, binascii.Error):
            result.unusable += 1
            continue
        result.observations.resources.append(
            WebResource(
                url=url,
                path=None,
                status=status,
                size=None if body is None else len(body),
                redirect=_location(headers) or (response.get("redirectURL") or None),
                content_type=_content_type(headers) or content.get("mimeType"),
                headers=headers,
                body=body,
                method=method,
                parameters=_names(parameters),
            )
        )
        result.imported += 1
    return result


def parse_burp(data: bytes, origin: str, names: tuple[str, ...] = ()) -> Capture:
    try:
        root = fromstring(data, forbid_dtd=False)
    except (ParseError, DefusedXmlException, ValueError) as exc:
        raise ImportDataError("Not a readable Burp XML export.") from exc
    if root.tag != "items":
        raise ImportDataError("Not a Burp 'save items' export (<items> is missing).")
    items = root.findall("item")
    if len(items) > MAX_ENTRIES:
        raise ImportDataError(f"More than {MAX_ENTRIES} items; export a smaller selection.")
    match = _matcher(origin, names)
    result = Capture(Observations())

    def message(item, tag: str) -> bytes:
        node = item.find(tag)
        if node is None or not node.text:
            return b""
        if node.get("base64") == "true":
            return base64.b64decode(node.text)
        return node.text.encode("utf-8", errors="replace")

    for item in items:
        raw = (item.findtext("url") or "").strip()
        url = match(raw)
        if url is None:
            result.other_origins += 1
            continue
        try:
            request, response = message(item, "request"), message(item, "response")
            resource = curl.parse(response[: MAX_BODY + 65536], url, headers_only=True)
            parsed = resource.resources[-1]
            separator = b"\r\n\r\n" if b"\r\n\r\n" in response else b"\n\n"
            body = response.split(separator, 1)[1][:MAX_BODY] if separator in response else b""
            head, _, sent = request.partition(b"\r\n\r\n")
            method = (item.findtext("method") or head.split(b" ", 1)[0].decode()).strip().upper()
            if not METHOD.fullmatch(method):
                raise ValueError
            kind = re.search(rb"(?im)^content-type:\s*(\S+)", head)
            parameters = _query_names(raw) + _body_names(
                sent.decode("utf-8", errors="replace"),
                kind[1].decode("latin-1").lower() if kind else "",
            )
        except (ImportDataError, ValueError, IndexError, binascii.Error, UnicodeError):
            result.unusable += 1
            continue
        headers = _headers(parsed.headers)
        result.observations.resources.append(
            WebResource(
                url=url,
                path=None,
                status=parsed.status,
                size=len(body),
                redirect=_location(headers),
                content_type=_content_type(headers),
                headers=headers,
                body=None if method == "HEAD" else body,
                method=method,
                parameters=_names(parameters),
            )
        )
        result.imported += 1
    return result
