"""Local, deterministic reading of responses that are already stored.

Nothing here sends traffic, runs JavaScript, submits a form or follows a link. A path found inside
a page is only *referenced*; it counts as *observed* when a response for it is recorded. Cookie
values are never kept.
"""

import json
import re
from dataclasses import dataclass, field
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from zeroscope.overview import webinfo, webtech

# Bytes of each response that are analysed. The stored evidence always stays complete.
MAX_ANALYZED = 256 * 1024
MAX_COMMENT = 160
SKIPPED_SCHEMES = ("javascript:", "mailto:", "data:", "tel:", "#", "about:", "blob:")
STRING_REFERENCE = re.compile(
    r"""["'`]((?:https?:)?//[A-Za-z0-9\[][^"'`\s<>\\]{2,200}|/[A-Za-z0-9_\-.~][^"'`\s<>\\]{0,200})["'`]"""
)
API_PATH = re.compile(
    r"(?i)(?:/(?:api|graphql|rest|swagger|openapi|wsdl|v\d{1,2})(?:[/.?-]|$)"
    r"|/xmlrpc\.php|\.(?:json|wsdl)(?:\?|$))"
)
# A quoted string in script text that has the shape of a path, without query or spaces.
PATH_STRING = re.compile(r"/[A-Za-z0-9_.~%-]{2,}(?:/[A-Za-z0-9_.~%{}-]*)*")
SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=([^\s*'\"]{1,300})")
JS_CALL = re.compile(
    r"(?i)\b(fetch|axios\.(?:get|post|put|patch|delete|head)|"
    r"(?:import|require))\s*\(\s*(['\"])([^'\"\r\n]{1,300})\2(?=\s*[,\)])"
)
JS_IMPORT = re.compile(
    r"(?m)\b(?:import|export)\s+(?:[^;\n]{0,160}?\s+from\s+)?(['\"])([^'\"\r\n]{1,300})\1"
)
JS_OPEN = re.compile(
    r"(?i)\.open\(\s*(['\"])(GET|HEAD|POST|PUT|PATCH|DELETE)\1\s*,\s*"
    r"(['\"])([^'\"\r\n]{1,300})\3(?=\s*[,\)])"
)
JS_PARAMETER = re.compile(
    r"(?i)\b(?:searchParams|params)\.(?:append|set)\(\s*['\"]([A-Za-z0-9_.-]{1,80})['\"]"
)
SITEMAP_LOCATION = re.compile(r"(?is)<loc>\s*([^<\s]{1,500})\s*</loc>")
SECURITY_LINK = re.compile(r"(?im)^[A-Za-z-]+:\s*(https?://\S{1,300}|/\S{1,300})\s*$")
LINK_HEADER = re.compile(r"<([^<>\s]{1,500})>")
CSP_HOST = re.compile(r"(?i)(?:https?://|wss?://)([a-z0-9][a-z0-9.-]{1,200}\.[a-z]{2,24})")
HTTP_METHODS = ("get", "head", "post", "put", "patch", "delete")
VERSIONED_SCRIPT = re.compile(
    r"(?i)/(jquery|jquery-ui|bootstrap|angular|vue|react|lodash|moment)[-./@]"
    r"v?(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)"
)
# Default cookie names; the cookie suggests the technology, it does not prove it.
COOKIE_HINTS = (
    ("phpsessid", "PHP"),
    ("jsessionid", "Java servlet container"),
    ("asp.net_sessionid", "ASP.NET"),
    (".aspnetcore.", "ASP.NET Core"),
    ("aspsessionid", "classic ASP"),
    ("laravel_session", "Laravel"),
    ("connect.sid", "Express (Node.js)"),
    ("wordpress_", "WordPress"),
    ("wp-settings", "WordPress"),
    ("csrftoken", "Django"),
    ("cfid", "ColdFusion"),
    ("cftoken", "ColdFusion"),
)
PATH_HINTS = (
    ("/wp-content/", "WordPress"),
    ("/wp-includes/", "WordPress"),
    ("/_next/static/", "Next.js"),
    ("/_nuxt/", "Nuxt"),
    ("/sites/default/files/", "Drupal"),
    ("/media/jui/", "Joomla"),
    ("/components/com_", "Joomla"),
)


@dataclass(frozen=True)
class Response:
    """One stored answer of an origin."""

    url: str
    status: int
    content_type: str
    body: bytes
    truncated: bool = False
    headers: tuple[tuple[str, str], ...] = ()
    import_id: int | None = None


@dataclass(frozen=True)
class Reference:
    value: str  # path (with query) on the same origin, or a full URL elsewhere
    page: str  # where it was seen first
    observed: str | None = None  # status of a recorded response for that path


@dataclass(frozen=True)
class Form:
    page: str
    method: str
    action: str
    fields: tuple[tuple[str, str], ...]  # (name, type)
    import_id: int | None = None

    @property
    def asks_password(self) -> bool:
        return any(kind == "password" for _, kind in self.fields)


@dataclass(frozen=True)
class Parameter:
    name: str
    state: str  # declared in a response or observed in a recorded request
    source: str


@dataclass
class Content:
    pages: int = 0  # responses whose body was analysed
    truncated: int = 0  # of those, how many only in part
    metadata: list[tuple[str, str]] = field(default_factory=list)
    comments: list[tuple[str, str]] = field(default_factory=list)  # page, text
    indications: list[tuple[str, str]] = field(default_factory=list)  # technology, evidence
    technologies: list[webtech.Technology] = field(default_factory=list)
    js_calls: list[tuple[str, str, str]] = field(default_factory=list)  # page, method, literal
    dependencies: list[tuple[str, str]] = field(default_factory=list)  # page, module specifier
    cookies: list[tuple[str, str]] = field(default_factory=list)  # name, attributes
    cookie_imports: dict[str, int | None] = field(default_factory=dict)
    links: list[Reference] = field(default_factory=list)
    scripts: list[Reference] = field(default_factory=list)
    api: list[Reference] = field(default_factory=list)
    external: list[Reference] = field(default_factory=list)  # other origins; never contacted
    forms: list[Form] = field(default_factory=list)
    parameters: list[str] = field(default_factory=list)
    parameter_facts: list[Parameter] = field(default_factory=list)
    hostnames: list[tuple[str, str]] = field(default_factory=list)  # name, where it appears
    # (page, how it is referenced, path on this origin or full URL elsewhere)
    relations: list[tuple[str, str, str]] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(
            self.metadata
            or self.comments
            or self.indications
            or self.technologies
            or self.js_calls
            or self.dependencies
            or self.cookies
            or self.links
            or self.scripts
            or self.api
            or self.external
            or self.forms
            or self.parameters
            or self.hostnames
        )


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.resources: list[str] = []
        self.inline: list[str] = []
        self.comments: list[str] = []
        self.metadata: list[tuple[str, str]] = []
        self.forms: list[tuple[str, str, list[tuple[str, str]]]] = []
        self.markers: list[tuple[str, str]] = []
        self._form: list[tuple[str, str]] | None = None
        self._script = False

    def handle_starttag(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        if re.fullmatch(webtech.VERSION, values.get("ng-version", "")):
            self.markers.append(("Angular " + values["ng-version"][:20], "ng-version attribute"))
        if "data-reactroot" in values:
            self.markers.append(("React", "data-reactroot attribute"))
        if tag == "base" and values.get("href") and self.base is None:
            self.base = values["href"]
        elif tag in ("a", "area") and values.get("href"):
            self.links.append(values["href"])
        elif tag == "link" and values.get("href"):
            self.resources.append(values["href"])
        elif tag in ("iframe", "frame", "img", "embed") and values.get("src"):
            (self.links if tag in ("iframe", "frame") else self.resources).append(values["src"])
        elif tag == "script":
            self._script = True
            if values.get("src"):
                self.scripts.append(values["src"])
        elif tag == "meta":
            self._meta(values)
        elif tag == "form":
            self._form = []
            method = values.get("method", "get").strip().upper() or "GET"
            self.forms.append((method[:10], values.get("action", ""), self._form))
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            name = values.get("name", "").strip()
            if name:
                kind = values.get("type", "") if tag in ("input", "button") else tag
                self._form.append((name[:80], (kind or "text").lower()[:20]))

    def _meta(self, values: dict[str, str]) -> None:
        content = " ".join(values.get("content", "").split())[:160]
        name = (values.get("name") or values.get("property") or "").strip().lower()[:60]
        if name in ("generator", "author", "application-name", "framework", "version") and content:
            self.metadata.append((name, content))
        if values.get("http-equiv", "").lower() == "refresh" and "=" in content:
            self.links.append(content.split("=", 1)[1].strip(" '\""))

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._script:
            self.inline.append(data)

    def handle_comment(self, data):
        text = " ".join(data.split())
        if text and not text.startswith(("[if", "<![endif")):
            self.comments.append(text[:MAX_COMMENT])


def _origin_key(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or port is None:
        return None
    return parts.scheme, parts.hostname.lower(), port


def _local(parts) -> str:
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def cookie_attributes(header: str) -> tuple[str, str] | None:
    """Read the cookie name and displayable attributes without its value."""
    first, *rest = header.split(";")
    name = first.split("=", 1)[0].strip()[:80]
    if not name:
        return None
    flags = {}
    for part in rest:
        key, _, value = part.strip().partition("=")
        flags[key.lower()] = value.strip()[:60]
    described = [label for label in ("HttpOnly", "Secure") if label.lower() in flags]
    described += [f"no {label}" for label in ("HttpOnly", "Secure") if label.lower() not in flags]
    described += [
        f"{label}={flags[label.lower()]}"
        for label in ("SameSite", "Domain", "Path")
        if flags.get(label.lower())
    ]
    return name, "; ".join(described)


class _Collector:
    def __init__(self, origin: str, target: str, observed: dict[str, str]) -> None:
        self.origin = _origin_key(origin)
        self.target = target.lower()
        self.observed = observed
        self.content = Content()
        self.seen: dict[str, set] = {}

    def add(self, bucket: str, key, item) -> None:
        keys = self.seen.setdefault(bucket, set())
        if key not in keys:
            keys.add(key)
            getattr(self.content, bucket).append(item)

    def host(self, url: str, where: str) -> None:
        key = _origin_key(url)
        if key and key[1] != self.target:
            self.add("hostnames", key[1], (key[1], where))

    def indicate(self, technology: str, evidence: str) -> None:
        self.add("indications", technology, (technology, evidence))

    def parameter(self, name: str, page: str) -> None:
        self.add("parameters", name, name)
        path, separator, reference = page.rpartition(" #")
        if not separator or not reference.isdecimal():
            path, reference = page, ""
        source = path.split("?", 1)[0] or "/"
        if reference:
            source += f" #{reference}"
        fact = Parameter(name, "declared", source)
        self.add("parameter_facts", fact, fact)

    def path_hints(self, path: str) -> None:
        for marker, technology in PATH_HINTS:
            if marker in path:
                self.indicate(technology, f"referenced path {marker}")

    def reference(
        self, bucket: str, raw: str, base: str, page: str, kind: str | None = None
    ) -> None:
        """Note one address. Buckets "resources" and "strings" feed only the resource map."""
        kind = kind or {"links": "link", "scripts": "script", "resources": "asset"}.get(
            bucket, "string"
        )
        raw = raw.strip()
        if not raw or len(raw) > 500 or raw.lower().startswith(SKIPPED_SCHEMES):
            return
        try:
            url = urljoin(base, raw)
            parts = urlsplit(url)
        except ValueError:
            return
        key = _origin_key(url)
        if key is None:
            return
        self.path_hints(parts.path)
        if match := VERSIONED_SCRIPT.search(parts.path):
            self.indicate(f"{match[1].lower()} {match[2]}", f"file name {parts.path[-60:]}")
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if key == self.origin and 0 < len(name) <= 80:
                self.parameter(name, page)
        if key != self.origin:
            self.host(url, f"URL on {page}")
            shown = url.split("#", 1)[0]
            self.add("external", shown, Reference(shown, page))
            self.add("relations", (page, kind, shown), (page, kind, shown))
            return
        value = _local(parts)
        item = Reference(value, page, self.observed.get(value))
        self.add("relations", (page, kind, value), (page, kind, value))
        if API_PATH.search(value):
            self.add("api", value, item)
        elif bucket not in ("resources", "strings"):
            self.add(bucket, value, item)

    def strings(self, text: str, base: str, page: str) -> None:
        """Quoted addresses inside script text. They are read, never evaluated."""
        for match in STRING_REFERENCE.finditer(text):
            value = match[1]
            self.path_hints(value)
            if value.startswith(("//", "http")) or API_PATH.search(value):
                self.reference("links", value, base, page, "string")
            elif PATH_STRING.fullmatch(value):
                self.reference("strings", value, base, page, "string")
        for match in SOURCE_MAP.finditer(text):
            if not match[1].startswith("data:"):
                self.reference("resources", match[1], base, page, "sourcemap")

    def javascript(self, text: str, base: str, page: str, import_id: int | None) -> None:
        """Record static literals only; dynamic expressions are not evaluated."""
        source = page.split("?", 1)[0] or "/"
        if import_id is not None:
            source += f" #{import_id}"
        for match in JS_CALL.finditer(text):
            call, value = match[1].lower(), match[3]
            if "${" in value or "\\" in value:
                continue
            if call in ("import", "require"):
                self.dependency(value, base, page, source)
                continue
            method = call.split(".", 1)[1].upper() if "." in call else "unknown"
            self.js_call(method, value, base, page, source)
        for match in JS_OPEN.finditer(text):
            self.js_call(match[2].upper(), match[4], base, page, source)
        for match in JS_IMPORT.finditer(text):
            self.dependency(match[2], base, page, source)
        for match in JS_PARAMETER.finditer(text):
            self.parameter(match[1], source)

    def js_call(self, method: str, value: str, base: str, page: str, source: str) -> None:
        if "${" in value or "\\" in value or value.lower().startswith(SKIPPED_SCHEMES):
            return
        try:
            parts = urlsplit(value)
        except ValueError:
            return
        if parts.scheme and parts.scheme.lower() not in ("http", "https"):
            return
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if 0 < len(name) <= 80:
                self.parameter(name, source)
        # Do not publish literal credentials, query values or fragments in derived output.
        shown = parts.path or "/"
        if parts.scheme or parts.netloc:
            shown = f"{parts.scheme or 'https'}://{parts.hostname or ''}{shown}"
        self.add("js_calls", (source, method, shown), (source, method, shown))
        if not value.startswith(("/", "http://", "https://", "//")):
            self.reference("strings", parts.path, base, page, "js-literal")

    def dependency(self, value: str, base: str, page: str, source: str) -> None:
        if "${" in value or "\\" in value or value.lower().startswith(SKIPPED_SCHEMES):
            return
        try:
            parts = urlsplit(value)
        except ValueError:
            return
        if parts.scheme and parts.scheme.lower() not in ("http", "https"):
            return
        shown = parts.path or "/"
        if parts.scheme or parts.netloc:
            shown = f"{parts.scheme or 'https'}://{parts.hostname or ''}{shown}"
        self.add("dependencies", (source, shown), (source, shown))
        if value.startswith(("./", "../", "/", "http://", "https://", "//")):
            self.reference("strings", shown, base, page, "js-literal")

    def headers(self, response: Response, page: str) -> None:
        for name, value in response.headers:
            lowered = name.lower()
            if lowered == "set-cookie":
                self.cookie(value, response.import_id)
            elif lowered in ("location", "content-location"):
                kind = "redirect" if lowered == "location" else "header"
                self.reference("links", value, response.url, page, kind)
            elif lowered == "link":
                for address in LINK_HEADER.findall(value)[:20]:
                    self.reference("resources", address, response.url, page, "header")
            elif lowered in ("sourcemap", "x-sourcemap"):
                self.reference("resources", value, response.url, page, "sourcemap")
            elif lowered.startswith("content-security-policy"):
                for host in CSP_HOST.findall(value)[:30]:
                    if host.lower() != self.target:
                        self.add("hostnames", host.lower(), (host.lower(), f"CSP on {page}"))

    def cookie(self, header: str, import_id: int | None) -> None:
        attributes = cookie_attributes(header)
        if attributes is None:
            return
        name, flags = attributes
        self.add("cookies", name, (name, flags))
        self.content.cookie_imports.setdefault(name, import_id)
        for marker, technology in COOKIE_HINTS:
            if name.lower().startswith(marker):
                self.indicate(technology, f"cookie name {name}")

    def body(self, response: Response, page: str) -> None:
        data = response.body
        if not data or b"\x00" in data[:1024]:
            return
        kind = response.content_type.lower()
        path = urlsplit(response.url).path.lower()
        text = data.decode("utf-8", errors="replace")
        if path == "/robots.txt":
            if response.status == 200:
                self.robots(data, response.url, page)
            return
        script = "javascript" in kind or path.endswith(".js")
        sitemap = not script and ("<urlset" in text[:2000] or "<sitemapindex" in text[:2000])
        security = path.endswith("/security.txt")
        markup = not script and not sitemap and ("html" in kind or text.lstrip()[:1] == "<")
        mapping = path.endswith(".map")
        if not (script or markup or sitemap or security or mapping or "json" in kind):
            return
        self.content.pages += 1
        self.content.truncated += response.truncated
        if sitemap:
            for address in SITEMAP_LOCATION.findall(text):
                self.reference("resources", unescape(address), response.url, page, "sitemap")
            return
        if security:
            for address in SECURITY_LINK.findall(text):
                self.reference("resources", address, response.url, page, "link")
            return
        if not markup:
            if not (
                ("json" in kind or path.endswith(".json")) and self.api_description(response, page)
            ):
                if script:
                    self.javascript(text, response.url, page, response.import_id)
                self.strings(text, response.url, page)
            return
        parsed = _Page()
        try:
            parsed.feed(text)
            parsed.close()
        except Exception:  # malformed markup: keep what was read before it
            pass
        try:
            base = urljoin(response.url, parsed.base) if parsed.base else response.url
        except ValueError:
            base = response.url
        for bucket in ("scripts", "links", "resources"):
            for value in getattr(parsed, bucket):
                self.reference(bucket, value, base, page)
        for chunk in parsed.inline:
            self.strings(chunk, base, page)
        for name, value in parsed.metadata:
            self.add("metadata", (name, value), (name, value))
        for comment in parsed.comments:
            self.add("comments", comment, (page, unescape(comment)))
        for technology, evidence in parsed.markers:
            self.indicate(technology, evidence)
        for method, action, fields in parsed.forms:
            self.form(method, action, tuple(dict.fromkeys(fields)), base, page, response.import_id)

    def robots(self, data: bytes, base: str, page: str) -> None:
        """Paths a robots.txt names; they are listed by the site, not verified."""
        for directive, value in webinfo.robots_entries(data):
            bucket = "sitemap" if directive == "Sitemap" else "robots"
            if value.startswith(("/", "http://", "https://")):
                self.reference("resources", value, base, page, bucket)

    def api_description(self, response: Response, page: str) -> bool:
        """Paths and parameter names declared by an OpenAPI or Swagger document."""
        try:
            document = json.loads(response.body)
        except (ValueError, RecursionError):
            return False
        if not isinstance(document, dict):
            return False
        declared = document.get("openapi") or document.get("swagger")
        paths = document.get("paths")
        if not declared or not isinstance(paths, dict):
            return False
        base = document.get("basePath")
        base = base.rstrip("/") if isinstance(base, str) and base.startswith("/") else ""
        label = f"{str(declared)[:20]}, {len(paths)} paths on {page}"
        self.add("metadata", ("api description", label), ("api description", label))
        for name, item in list(paths.items())[:2000]:
            if not isinstance(name, str) or not name.startswith("/") or not isinstance(item, dict):
                continue
            methods = [method for method in HTTP_METHODS if method in item]
            kind = "api-spec" if "get" in methods else "api-spec-write"
            self.reference("resources", base + name, response.url, page, kind)
            for method in methods:
                operation = item[method] if isinstance(item[method], dict) else {}
                for parameter in operation.get("parameters", []) or []:
                    label = parameter.get("name") if isinstance(parameter, dict) else None
                    if isinstance(label, str) and 0 < len(label) <= 80:
                        self.parameter(label, page)
        return True

    def form(
        self, method: str, action: str, fields: tuple, base: str, page: str, import_id: int | None
    ) -> None:
        try:
            url = urljoin(base, action.strip())
            parts = urlsplit(url)
        except ValueError:
            return
        key = _origin_key(url)
        shown = _local(parts) if key == self.origin else url[:300]
        if key and key != self.origin:
            self.host(url, f"form action on {page}")
        if key:
            self.add("relations", (page, "form", shown), (page, "form", shown))
        item = Form(page, method, shown, fields, import_id)
        self.add("forms", (method, shown, fields), item)
        for name, _ in fields:
            self.parameter(name, page)


def analyze(
    origin: str,
    target: str,
    responses: list[Response],
    observed: dict[str, str],
    redirects: list[tuple[str, str]] = (),
) -> Content:
    """Everything the stored responses of one origin mention, without duplicates.

    ``observed`` maps each path with a recorded response to its status.
    """
    collector = _Collector(origin, target, observed)
    for response in responses:
        page = _local(urlsplit(response.url))
        for fact in webtech.analyze(response):
            collector.add("technologies", fact, fact)
        collector.headers(response, page)
        collector.body(response, page)
    # Redirects reported by a tool that did not keep the response headers.
    for url, location in redirects:
        collector.reference("resources", location, url, _local(urlsplit(url)), "redirect")
    return collector.content
