"""Conservative technology indications from already stored HTTP responses.

Confirmed means an observed script has a recognizable distribution banner, not that a
server installation or its version has been independently verified. No code is executed.
"""

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_TECHNOLOGIES = 100
VERSION = r"\d{1,4}(?:\.\d{1,4}){1,3}(?:[-+][A-Za-z0-9.]+)?"
GENERATOR = re.compile(
    rf"(?i)^(wordpress|drupal|joomla!?|ghost|mediawiki)(?:\s+({VERSION}))?(?:\s|$)"
)
FILES = re.compile(
    rf"(?i)(?:^|/)(jquery|bootstrap|angular|vue|react)(?:[.-](?:v)?({VERSION}))?"
    r"(?:\.min)?\.(?:js|css)(?:$|\?)"
)
PATHS = (
    ("/wp-content/", "WordPress"),
    ("/wp-includes/", "WordPress"),
    ("/sites/default/files/", "Drupal"),
    ("/media/jui/", "Joomla"),
    ("/_next/static/", "Next.js"),
    ("/_nuxt/", "Nuxt"),
)
BANNERS = (
    ("jQuery", re.compile(rf"(?i)^\s*/\*!?\s*jQuery(?: JavaScript Library)?\s+v({VERSION})\b")),
    ("Bootstrap", re.compile(rf"(?i)^\s*/\*!?\s*Bootstrap\s+v({VERSION})\b")),
    ("Vue", re.compile(rf"(?i)^\s*/\*!?\s*Vue(?:\.js)?\s+v({VERSION})\b")),
    ("React", re.compile(rf"(?i)^\s*/\*\*?\s*@license\s+React\s+v({VERSION})\b")),
)


@dataclass(frozen=True)
class Technology:
    name: str
    state: str  # confirmed artifact signature, probable declaration/marker, unverified reference
    version: str | None
    evidence: str
    source: str


def describe(fact: Technology) -> str:
    version = f" {fact.version}" if fact.version else ""
    return f"{fact.name}{version} [{fact.state}; {fact.evidence}; {fact.source}]"


class _Markers(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.facts: list[tuple[str, str, str | None, str]] = []

    def handle_starttag(self, tag, attrs):
        values = {key.lower(): value or "" for key, value in attrs}
        if tag == "meta" and values.get("name", "").casefold() == "generator":
            value = " ".join(values.get("content", "").split())[:160]
            if match := GENERATOR.match(value):
                names = {
                    "wordpress": "WordPress",
                    "drupal": "Drupal",
                    "joomla": "Joomla",
                    "ghost": "Ghost",
                    "mediawiki": "MediaWiki",
                }
                name = names[match[1].replace("!", "").casefold()]
                self.facts.append((name, "probable", match[2], f"generator declares {value}"))
        if "data-reactroot" in values:
            self.facts.append(("React", "probable", None, "data-reactroot attribute"))
        if re.fullmatch(VERSION, values.get("ng-version", "")):
            self.facts.append(("Angular", "probable", values["ng-version"], "ng-version attribute"))
        if any(re.fullmatch(r"data-v-[0-9a-f]{6,12}", key) for key in values):
            self.facts.append(("Vue", "probable", None, "data-v scoped attribute"))
        for attribute in ("src", "href"):
            value = values.get(attribute, "")[:500]
            if not value:
                continue
            try:
                path = urlsplit(value).path
            except ValueError:
                continue
            for marker, technology in PATHS:
                if marker in path.lower():
                    self.facts.append((technology, "unverified", None, f"referenced {marker}"))
            if match := FILES.search(path):
                names = {
                    "jquery": "jQuery",
                    "bootstrap": "Bootstrap",
                    "angular": "Angular",
                    "vue": "Vue",
                    "react": "React",
                }
                self.facts.append(
                    (names[match[1].lower()], "unverified", None, f"referenced {path}")
                )


def analyze(response) -> list[Technology]:
    """Return individually sourced facts, with no inference from generic words alone."""
    try:
        page = urlsplit(response.url).path or "/"
    except ValueError:
        return []
    source = page + (f" #{response.import_id}" if response.import_id is not None else "")
    facts: list[Technology] = []
    for name, value in response.headers:
        if name.casefold() in ("server", "x-powered-by", "x-generator") and value.strip():
            facts.append(Technology(name, "probable", None, f"declared: {value[:160]}", source))
    if not response.body or b"\x00" in response.body[:1024]:
        return facts[:MAX_TECHNOLOGIES]
    text = response.body[: 256 * 1024].decode("utf-8", errors="replace")
    is_script = "javascript" in response.content_type.lower() or page.lower().endswith(".js")
    if is_script and 200 <= (response.status or 0) < 300:
        for name, pattern in BANNERS:
            if match := pattern.match(text[:2048]):
                facts.append(
                    Technology(name, "confirmed", match[1], "stored script banner", source)
                )
    if not is_script and ("html" in response.content_type.lower() or text.lstrip().startswith("<")):
        parser = _Markers()
        try:
            parser.feed(text)
        except Exception:
            pass
        successful = 200 <= (response.status or 0) < 300
        for name, state, version, evidence in parser.facts[:MAX_TECHNOLOGIES]:
            if not successful and state == "probable":
                state, version = "unverified", None
                evidence += f" (HTTP {response.status or 'unknown'})"
            facts.append(Technology(name, state, version, evidence, source))
    return facts[:MAX_TECHNOLOGIES]
