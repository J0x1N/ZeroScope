"""Resource map: extraction from stored responses, states, what may be requested, captures."""

import base64
import json
from urllib.parse import urlsplit

import pytest
from test_integrated import TARGET, fake_tools, invoke

from zeroscope.core.observations import ImportDataError
from zeroscope.overview import webcontent, webmap
from zeroscope.overview.build import build
from zeroscope.overview.model import WebRow
from zeroscope.parsers import captures
from zeroscope.storage.database import list_rows
from zeroscope.storage.views import read_view, summary

ORIGIN = f"http://{TARGET}"


def analyse(path, body, content_type="text/html", headers=(), status=200):
    response = webcontent.Response(ORIGIN + path, status, content_type, body, headers=headers)
    return webcontent.analyze(ORIGIN, TARGET, [response], {})


def targets(content, kind):
    return [value for _, found, value in content.relations if found == kind]


def test_relations_from_markup_scripts_and_headers():
    content = analyse(
        "/",
        b'<script src="/app.js"></script><a href="/a">a</a><img src="/logo.png">'
        b'<form action="/login" method="post"><input name="user"></form>'
        b"<script>var routes = ['/dashboard', '/api/v2/users']</script>",
        headers=(
            ("Link", '</.well-known/x>; rel="x"'),
            ("Content-Security-Policy", "default-src 'self' https://cdn.example.test"),
        ),
    )
    assert targets(content, "script") == ["/app.js"]
    assert targets(content, "link") == ["/a"]
    assert targets(content, "form") == ["/login"]
    assert targets(content, "string") == ["/dashboard", "/api/v2/users"]
    assert targets(content, "asset") == ["/logo.png"]
    assert targets(content, "header") == ["/.well-known/x"]
    assert ("cdn.example.test", "CSP on /") in content.hostnames
    assert [item.value for item in content.links] == ["/a"]  # strings are only in the map


@pytest.mark.parametrize(
    "path, body, content_type, kind, expected",
    [
        ("/robots.txt", b"Disallow: /private/\nSitemap: /map.xml", "text/plain", "robots", None),
        (
            "/sitemap.xml",
            b"<?xml version='1.0'?><urlset><url><loc>http://192.0.2.10/p1</loc></url></urlset>",
            "application/xml",
            "sitemap",
            ["/p1"],
        ),
        (
            "/static/app.js",
            b"x()\n//# sourceMappingURL=app.js.map\n",
            "application/javascript",
            "sourcemap",
            ["/static/app.js.map"],
        ),
        (
            "/.well-known/security.txt",
            b"Policy: /policy.html\nContact: mailto:a@b.test\n",
            "text/plain",
            "link",
            ["/policy.html"],
        ),
    ],
)
def test_relations_from_standard_files(path, body, content_type, kind, expected):
    content = analyse(path, body, content_type)
    if expected is None:
        assert targets(content, "robots") == ["/private/"]
        assert targets(content, "sitemap") == ["/map.xml"]
    else:
        assert targets(content, kind) == expected


def test_api_description_separates_reading_from_writing():
    document = {
        "swagger": "2.0",
        "basePath": "/v1",
        "paths": {
            "/items": {"get": {"parameters": [{"name": "page"}]}},
            "/items/purchase": {"post": {"parameters": [{"name": "card"}]}},
        },
    }
    content = analyse("/swagger.json", json.dumps(document).encode(), "application/json")
    assert targets(content, "api-spec") == ["/v1/items"]
    assert targets(content, "api-spec-write") == ["/v1/items/purchase"]
    assert content.parameters == ["page", "card"]
    assert webmap.skip_reason("/v1/x", ["api-spec-write"])


@pytest.mark.parametrize(
    "path, kinds",
    [
        ("/logout", ["link"]),
        ("/account/sign-out", ["link"]),
        ("/users/deleteAll", ["link"]),
        ("/admin/reset.php", ["redirect"]),
        ("/item?id=1", ["link"]),
        ("/users/{id}", ["api-spec"]),
        ("/users/:id", ["string"]),
        ("/images/a.png", ["link"]),
        ("/login", ["form"]),
        ("/a/%2e%2e/b", ["link"]),
        ("/a b", ["link"]),
    ],
)
def test_what_is_never_requested_automatically(path, kinds):
    assert webmap.skip_reason(path, kinds)


@pytest.mark.parametrize(
    "path, kinds",
    [
        ("/login", ["form", "link"]),
        ("/address", ["link"]),
        ("/old/backup", ["link"]),
        ("/updates/news.html", ["link"]),
        ("/.git/HEAD", ["robots"]),
    ],
)
def test_ordinary_paths_may_be_requested(path, kinds):
    assert webmap.skip_reason(path, kinds) is None


def row(path, status, *, method="GET", tool="curl", size="10", redirect=None, number=1):
    return WebRow(ORIGIN + path, path, status, method, size, redirect, tool, (number,))


def test_states_are_told_apart():
    rows = [
        row("/", "200"),
        row("/there", "200"),
        row("/forbidden", "403"),
        row("/gone", "404"),
        row("/same", "200"),
    ]
    relations = [("/", "link", path) for path in ("/there", "/later", "/logout", "/silent")]
    relations.append(("/", "link", "http://other.test/"))
    found = webmap.build(
        rows,
        relations,
        {"/there": b"real content", "/same": b"Not here: same"},
        baseline=webmap.Baseline("/nf-1", 200, b"Not here: nf-1"),
        unanswered={"/silent"},
    )
    states = {resource.path: resource.state for resource in found.resources}
    assert states == {
        "/": "verified",
        "/there": "verified",
        "/forbidden": "inaccessible",
        "/gone": "absent",
        "/same": "ambiguous",
        "/later": "pending",
        "/logout": "skipped",
        "/silent": "inaccessible",
    }
    assert found.external == ["http://other.test/"]
    assert found.observed == 6 and found.referenced == 4


def test_redirects_like_those_of_missing_paths_are_ambiguous():
    rows = [
        row("/admin", "302", redirect="/login?next=/admin"),
        row("/real", "302", redirect="/real/home"),
    ]
    baseline = webmap.Baseline("/nf-9", 302, location="/login?next=/nf-9")
    found = webmap.build(rows, [], {}, baseline=baseline)
    assert {r.path: r.state for r in found.resources} == {
        "/admin": "ambiguous",
        "/real": "verified",
    }


@pytest.mark.parametrize(
    "path, kinds",
    [
        ("/app.js", ["script"]),
        ("/static/app.js.map", ["sourcemap"]),
        ("/bundle", ["script"]),  # no extension: the way it was referenced says what it is
        ("/lib/x.mjs", ["link"]),
        ("/lib/x.MAP", ["robots"]),
        ("/lib/x.js?v=1", ["link"]),
    ],
)
def test_scripts_and_source_maps_are_never_requested(path, kinds):
    assert webmap.skip_reason(path, kinds) == webmap.SCRIPT_SKIP


def test_an_observed_script_stays_observed_but_is_never_asked_for_again():
    rows = [row("/", "200"), row("/app.js", "200")]
    found = webmap.build(rows, [("/", "script", "/app.js"), ("/", "script", "/later.js")], {})
    states = {resource.path: resource.state for resource in found.resources}
    assert states["/app.js"] == "verified" and states["/later.js"] == "skipped"
    for everything in (False, True):
        for again in (False, True):
            assert not found.candidates(everything=everything, again=again)


def test_candidates_depend_on_mode_and_resume():
    rows = [
        row("/", "200"),
        row("/seen", "200"),
        row("/dir", "200", method="HEAD", tool="gobuster"),
    ]
    relations = [
        ("/", "script", "/app.js"),
        ("/", "redirect", "/moved"),
        ("/", "link", "/next"),
        ("/", "link", "/seen"),
        ("/", "link", "/report.pdf"),
    ]
    found = webmap.build(rows, relations, {})
    # By default only a redirect target is asked, with HEAD: no body is downloaded.
    assert found.candidates(everything=False, again=True) == [("/moved", "headers")]
    assert sorted(found.candidates(everything=True, again=False)) == [
        ("/dir", "resource"),  # enumeration saw it with HEAD: its content was never read
        ("/moved", "resource"),
        ("/next", "resource"),
        ("/report.pdf", "headers"),
    ]
    assert not {"/app.js"} & {path for path, _ in found.candidates(everything=True, again=True)}
    assert ("/seen", "resource") in found.candidates(everything=True, again=True)


PAGE = (
    b'<script src="/app.js"></script>'
    b'<a href="/docs">d</a><a href="/logout">out</a><a href="/find?q=1">q</a>'
    b'<a href="/api/items">api</a>'
    b'<a href="http://other.test/x">x</a><form action="/send" method="post"></form>'
)
SITE = {
    "/": ("200 OK", "text/html", PAGE),
    "/app.js": ("200 OK", "application/javascript", b"fetch('/api/items')"),
    "/robots.txt": ("200 OK", "text/plain", b"Disallow: /private/\n"),
    "/docs": ("200 OK", "text/html", b'<a href="/docs/more">m</a>'),
    "/docs/more": ("200 OK", "text/html", b"more"),
    "/api/items": ("200 OK", "application/json", b"[]"),
    "/private/": ("403 Forbidden", "text/html", b"no"),
}


def site(pages, requested, *, fail=()):
    """A behaviour for fake_tools: curl answers from ``pages`` and notes what was asked."""

    def behaviour(process, arguments):
        if process.tool != "curl" or "--version" in arguments:
            return None
        url = arguments[-1]
        parts = urlsplit(url)
        assert parts.netloc == TARGET and not parts.query, url
        path = parts.path or "/"
        method = "HEAD" if "--head" in arguments else "OPTIONS" if "OPTIONS" in arguments else "GET"
        requested.append((method, path))
        if path in fail:
            process.returncode = 28
            return b"", b"curl: (28) timed out"
        status, kind, body = pages.get(path, ("404 Not Found", "text/plain", b"missing"))
        head = f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n"
        return head.encode() + (b"" if method == "HEAD" else body), b""

    return behaviour


def web(root, *extra):
    return invoke(["web", TARGET, "--url", ORIGIN, "--get", "-w", str(root), *extra])


def test_no_script_source_map_or_content_file_is_downloaded_by_default(tmp_path, monkeypatch):
    requested = []
    fake_tools(monkeypatch, b"", behaviour=site(SITE, requested))
    result = web(tmp_path / "w")
    assert result.exit_code == 0, (result.output, result.exception)
    paths = [path for _, path in requested]
    # Only the explicit --get queries: HEAD, GET / and /robots.txt, OPTIONS. Nothing else.
    assert set(requested) == {("HEAD", "/"), ("GET", "/"), ("GET", "/robots.txt"), ("OPTIONS", "/")}
    assert not {"/app.js", "/sitemap.xml", "/.well-known/security.txt"} & set(paths)
    assert not any(path.startswith("/nf-") for path in paths)
    assert not {"/docs", "/api/items", "/private/", "/logout", "/send"} & set(paths)
    found = build(tmp_path / "w").web[0].map
    states = {resource.path: resource.state for resource in found.resources}
    reasons = {resource.path: resource.reason for resource in found.resources}
    # The script stays listed, with where it was referenced, and is never fetched.
    assert states["/app.js"] == "skipped" and "never downloaded" in reasons["/app.js"]
    assert states["/docs"] == states["/api/items"] == states["/private/"] == "pending"
    assert states["/logout"] == states["/send"] == states["/find?q=1"] == "skipped"


def test_check_references_verifies_without_queries_forms_or_actions(tmp_path, monkeypatch):
    requested = []
    fake_tools(monkeypatch, b"", behaviour=site(SITE, requested))
    result = web(tmp_path / "w", "--check-references")
    assert result.exit_code == 0, (result.output, result.exception)
    assert {method for method, _ in requested} == {"HEAD", "GET", "OPTIONS"}
    paths = {path for _, path in requested}
    assert {"/docs", "/docs/more", "/api/items", "/private/"} <= paths
    assert {"/sitemap.xml", "/.well-known/security.txt"} <= paths  # explicit request only
    assert not {"/logout", "/send", "/find", "/app.js"} & paths  # scripts: never downloaded
    found = build(tmp_path / "w").web[0].map
    states = {resource.path: resource.state for resource in found.resources}
    assert states["/docs/more"] == states["/api/items"] == "verified"
    assert states["/private/"] == "inaccessible" and states["/logout"] == "skipped"
    # The answer for a missing path is evidence, not a resource.
    assert not any("/nf-" in str(item[0]) for item in list_rows(tmp_path / "w", "resources"))
    assert not any("/nf-" in resource.path for resource in found.resources)
    recorded = summary(read_view(tmp_path / "w", TARGET))["Web resources"]
    assert recorded == len({path for path in paths if not path.startswith("/nf-")})
    shown = invoke(["map", "-w", str(tmp_path / "w"), "--relations"])
    assert shown.exit_code == 0
    assert "never requested" in shown.output and "other.test" in shown.output


def test_the_limit_leaves_the_rest_pending(tmp_path, monkeypatch):
    requested = []
    fake_tools(monkeypatch, b"", behaviour=site(SITE, requested))
    result = web(tmp_path / "w", "--check-references", "--max-references", "1")
    assert result.exit_code == 1, (result.output, result.exception)  # incomplete, and says so
    assert "left pending" in " ".join(result.output.split())
    counts = build(tmp_path / "w").web[0].map.counts()
    assert counts["pending"] >= 2


def test_an_origin_that_stops_answering_is_left_alone(tmp_path, monkeypatch):
    links = b"".join(b'<a href="/p%d">x</a>' % number for number in range(12))
    pages = {"/": ("200 OK", "text/html", links)}
    requested = []
    silent = {f"/p{number}" for number in range(12)}
    fake_tools(monkeypatch, b"", behaviour=site(pages, requested, fail=silent))
    result = web(tmp_path / "w", "--check-references")
    assert "stopped: 3 requests in a row" in " ".join(result.output.split())
    assert sum(path in silent for _, path in requested) == 3
    found = build(tmp_path / "w").web[0].map
    assert found.counts()["pending"] == 9 and found.counts()["inaccessible"] == 3


def test_rate_limiting_stops_the_reference_check(tmp_path, monkeypatch):
    pages = {
        "/": ("200 OK", "text/html", b'<a href="/a">a</a><a href="/b">b</a>'),
        "/a": ("429 Too Many Requests", "text/plain", b"slow"),
    }
    requested = []
    fake_tools(monkeypatch, b"", behaviour=site(pages, requested))
    web(tmp_path / "w", "--check-references")
    assert ("GET", "/b") not in requested
    states = {r.path: r.state for r in build(tmp_path / "w").web[0].map.resources}
    assert states == {**states, "/a": "inaccessible", "/b": "pending"}


def har(entries):
    return json.dumps({"log": {"entries": entries}}).encode()


def exchange(url, status=200, method="GET", body="", **request):
    return {
        "request": {"method": method, "url": url, **request},
        "response": {
            "status": status,
            "headers": [
                {"name": "Content-Type", "value": "text/html"},
                {"name": "Set-Cookie", "value": "sid=top-secret; Path=/; HttpOnly"},
            ],
            "content": {"text": body},
        },
    }


def test_har_keeps_names_and_never_values():
    data = har(
        [
            exchange("http://box.test/search?term=private-value", body='<a href="/x">x</a>'),
            exchange(
                "http://box.test/login",
                302,
                "POST",
                postData={"mimeType": "application/json", "text": '{"user": "a", "pass": "b"}'},
            ),
            exchange("http://elsewhere.test/"),
            exchange("https://box.test/"),
            {"request": {"url": "http://box.test/broken"}},
        ]
    )
    found = captures.parse_har(data, ORIGIN, ("box.test",))
    assert (found.imported, found.other_origins, found.unusable) == (2, 2, 1)
    first, second = found.observations.resources
    assert first.url == ORIGIN + "/search" and first.parameters == ("term",)
    assert second.method == "POST" and second.parameters == ("user", "pass")
    text = repr(found.observations)
    assert "top-secret" not in text and "private-value" not in text


def test_capture_import_feeds_the_map(tmp_path, monkeypatch):
    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    source = tmp_path / "capture.har"
    source.write_bytes(
        har(
            [
                exchange(ORIGIN + "/app", body='<a href="/app/hidden">h</a>'),
                exchange(ORIGIN + "/app/save", 200, "POST"),
            ]
        )
    )
    result = invoke(["import", "har", str(source), "--url", ORIGIN, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "including any cookies" in " ".join(result.output.split())
    data = build(root)
    states = {resource.path: resource for resource in data.web[0].map.resources}
    assert states["/app"].state == "verified" and "capture" in states["/app"].kinds
    assert states["/app/hidden"].state == "pending"
    assert states["/app/save"].methods == ("POST",)
    assert any("Imported by hand" in note for note in data.footnotes)
    other = invoke(["import", "har", str(source), "--url", "http://192.0.2.99", "-w", str(root)])
    assert other.exit_code != 0 and "--name" in other.output + other.stderr


def burp(url, request, response):
    def encoded(data):
        return base64.b64encode(data).decode()

    return (
        '<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items>'
        f"<item><url><![CDATA[{url}]]></url><method><![CDATA[POST]]></method>"
        f'<request base64="true">{encoded(request)}</request>'
        f'<response base64="true">{encoded(response)}</response></item></items>'
    ).encode()


def test_burp_items():
    request = (
        b"POST /do?token=abc HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        b"Cookie: s=1\r\n\r\nfield=value"
    )
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>done</p>"
    found = captures.parse_burp(burp(ORIGIN + "/do?token=abc", request, response), ORIGIN)
    (resource,) = found.observations.resources
    assert (resource.url, resource.status, resource.method) == (ORIGIN + "/do", 200, "POST")
    assert resource.parameters == ("token", "field") and resource.body == b"<p>done</p>"


def test_burp_entities_are_refused():
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE items [<!ENTITY a "aaaa">]>'
        b"<items><item><url>&a;</url></item></items>"
    )
    with pytest.raises(ImportDataError):
        captures.parse_burp(bomb, ORIGIN)


def test_manual_rootdse_and_dig_imports(tmp_path):
    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    ldif = tmp_path / "root.ldif"
    ldif.write_bytes(b"dn:\ndnsHostName: dc.lab.test\ndefaultNamingContext: DC=lab,DC=test\n")
    result = invoke(["import", "ldap", str(ldif), "--target", TARGET, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    shown = invoke(["windows", "-w", str(root)])
    assert "dc.lab.test" in shown.output
    bad = invoke(["import", "ldap", str(ldif), "--target", "dc.lab.test", "-w", str(root)])
    assert bad.exit_code != 0
