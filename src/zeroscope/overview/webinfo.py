"""Descriptive facts that an HTTP response states about itself.

Everything returned here is text the server sent. ZeroScope neither requests the paths a
``robots.txt`` mentions nor fingerprints products: it only repeats declared values so that the
reader can decide what to check by hand.
"""

import html
import re

MAX_BODY = 64 * 1024
MAX_ROBOTS = 40
TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
GENERATOR = re.compile(
    r"(?is)<meta\s[^>]*name\s*=\s*[\"']generator[\"'][^>]*content\s*=\s*[\"']([^\"']{1,200})"
)
ROBOTS = re.compile(r"(?im)^\s*(disallow|allow|sitemap)\s*:\s*(\S.*?)\s*(?:#.*)?$")
# Headers that name software or hand over a state token; the plain header list stays in the
# findings engine. Values are shown only for the first group.
DECLARING = ("x-powered-by", "x-generator", "x-aspnet-version", "x-aspnetmvc-version", "x-runtime")


def _text(body: bytes) -> str:
    return body[:MAX_BODY].decode("utf-8", errors="replace")


def title(body: bytes | None) -> str | None:
    match = TITLE.search(_text(body)) if body else None
    value = " ".join(html.unescape(match[1]).split()) if match else ""
    return value[:120] or None


def generator(body: bytes | None) -> str | None:
    match = GENERATOR.search(_text(body)) if body else None
    return " ".join(html.unescape(match[1]).split())[:120] if match else None


def robots_entries(body: bytes | None) -> list[tuple[str, str]]:
    """(directive, value) pairs of a robots.txt body, in order, without duplicates."""
    if not body:
        return []
    seen, entries = set(), []
    for match in ROBOTS.finditer(_text(body)):
        item = (match[1].capitalize(), match[2][:200])
        if item not in seen:
            seen.add(item)
            entries.append(item)
            if len(entries) >= MAX_ROBOTS:
                break
    return entries


def cookie_name(value: str) -> str:
    """Name of a Set-Cookie header; the value is a secret-like token and is never kept."""
    return value.split("=", 1)[0].strip()[:80]


def declared_software(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Server and technology headers as (name, value), in the order the response sent them."""
    return [
        (name, " ".join(value.split())[:160])
        for name, value in headers
        if name.lower() == "server" or name.lower() in DECLARING
    ]
