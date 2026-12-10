"""Deterministic analysis of stored web evidence; no code or network execution."""

import overview_data as lab
import pytest
from test_integrated import TARGET, fake_tools, invoke
from test_webmap import ORIGIN, site, web

from zeroscope.overview import webcontent, webmap
from zeroscope.overview.build import build
from zeroscope.reporting.reports import report


def content(body, *, path="/", kind="text/html", status=200, headers=()):
    response = webcontent.Response(ORIGIN + path, status, kind, body, headers=headers, import_id=12)
    return webcontent.analyze(ORIGIN, TARGET, [response], {})


@pytest.mark.parametrize(
    "declared, name, version",
    [
        ("WordPress 6.4.2", "WordPress", "6.4.2"),
        ("Drupal 10.2.1", "Drupal", "10.2.1"),
        ("Joomla! 4.4.0", "Joomla", "4.4.0"),
        ("Ghost 5.3.0", "Ghost", "5.3.0"),
        ("MediaWiki 1.41.0", "MediaWiki", "1.41.0"),
    ],
)
def test_cms_generator_is_declared_not_confirmed(declared, name, version):
    found = content(f'<meta name="generator" content="{declared}">'.encode()).technologies
    assert [(f.name, f.state, f.version) for f in found] == [(name, "probable", version)]
    assert "generator declares" in found[0].evidence and found[0].source == "/ #12"


def test_framework_markers_and_filename_are_separately_sourced():
    body = (
        b'<div data-reactroot></div><div ng-version="17.2.1"></div>'
        b'<p data-v-a1b2c3d4></p><script src="/js/jquery-3.7.1.min.js"></script>'
        b'<link href="/css/bootstrap-5.3.2.min.css">'
    )
    found = content(body).technologies
    assert {(f.name, f.state) for f in found} >= {
        ("React", "probable"),
        ("Angular", "probable"),
        ("Vue", "probable"),
        ("jQuery", "unverified"),
        ("Bootstrap", "unverified"),
    }
    assert next(f for f in found if f.name == "Angular").version == "17.2.1"


@pytest.mark.parametrize(
    "body,name,version",
    [
        (b"/*! jQuery v3.7.1 | license */\nwindow.jQuery={};", "jQuery", "3.7.1"),
        (b"/*! Bootstrap v5.3.2 */\n(function(){})();", "Bootstrap", "5.3.2"),
        (b"/*! Vue.js v3.4.2 */\nvar Vue={};", "Vue", "3.4.2"),
        (b"/** @license React v17.0.2 */\nvar React={};", "React", "17.0.2"),
    ],
)
def test_actual_successful_js_distribution_banner_is_confirmed(body, name, version):
    found = content(body, path="/lib.js", kind="application/javascript").technologies
    assert [(f.name, f.state, f.version) for f in found] == [(name, "confirmed", version)]
    assert "stored script banner" in found[0].evidence and "#12" in found[0].source
    assert not content(body, path="/lib.js", kind="application/javascript", status=404).technologies


def test_generic_technology_words_and_fake_names_do_not_identify_software():
    found = content(
        b"<p>React WordPress Vue Joomla Drupal jQuery 9.9.9</p>"
        b'<script src="/notjquery-9.9.9.min.js"></script>'
        b'<div ng-version="not-a-version"></div>'
    ).technologies
    assert not found


def test_error_page_generator_is_not_a_probable_site_identification():
    found = content(b'<meta name="generator" content="WordPress 6.4.2">', status=404)
    assert [(f.name, f.state, f.version) for f in found.technologies] == [
        ("WordPress", "unverified", None)
    ]


def test_query_reference_does_not_inherit_the_status_of_a_different_request():
    response = webcontent.Response(
        ORIGIN + "/", 200, "text/html", b'<a href="/find?q=one">search</a>'
    )
    found = webcontent.analyze(ORIGIN, TARGET, [response], {"/find": "200"})
    assert found.links[0].observed is None
    found = webcontent.analyze(ORIGIN, TARGET, [response], {"/find?q=one": "200"})
    assert found.links[0].observed == "200"


def test_server_is_declared_and_versions_are_not_inferred_from_a_filename():
    found = content(
        b'<script src="/js/jquery-3.7.1.min.js"></script>',
        headers=(("Server", "nginx/1.26.0"),),
    ).technologies
    assert any(f.name == "Server" and "nginx/1.26.0" in f.evidence for f in found)
    assert next(f for f in found if f.name == "jQuery").version is None


def test_javascript_literals_are_static_scoped_and_not_new_request_candidates():
    js = (
        b'fetch("./api/users?limit=10&token=secret"); '
        b'axios.post("../api/session", {}); import x from "./module.js"; '
        b'const lib = require("lodash"); params.set("page", "1"); '
        b'xhr.open("GET", "./v2/items", true); '
        b'fetch("https://outside.test/api/items"); fetch(`./api/${dynamic}`); '
        b'fetch("./dynamic/" + id);'
    )
    found = content(js, path="/assets/app.js", kind="application/javascript")
    assert ("/assets/app.js #12", "unknown", "./api/users") in found.js_calls
    assert ("/assets/app.js #12", "POST", "../api/session") in found.js_calls
    assert ("/assets/app.js #12", "GET", "./v2/items") in found.js_calls
    assert {"limit", "token", "page"} <= set(found.parameters)
    assert ("/assets/app.js #12", "lodash") in found.dependencies
    assert "secret" not in repr(found.js_calls)
    assert any(item.value.startswith("https://outside.test/") for item in found.external)
    assert not any("dynamic" in value for _, _, value in found.js_calls)
    mapped = webmap.build([], found.relations, {})
    paths = {item.path: item for item in mapped.resources}
    assert paths["/assets/api/users"].state == "skipped"
    assert paths["/api/session"].state == "skipped"
    assert paths["/assets/module.js"].state == "skipped"
    assert paths["/assets/v2/items"].state == "skipped"
    assert not mapped.candidates(everything=True, again=True)


def test_javascript_source_provenance_omits_query_values():
    response = webcontent.Response(
        ORIGIN + "/app.js?token=secret",
        200,
        "application/javascript",
        b'fetch("./api?key=private");',
        import_id=9,
    )
    found = webcontent.analyze(ORIGIN, TARGET, [response], {})
    assert found.js_calls == [("/app.js #9", "unknown", "./api")]
    assert found.parameter_facts[0].source == "/app.js #9"
    assert "secret" not in repr(found.js_calls) and "private" not in repr(found.js_calls)


def test_new_javascript_literals_do_not_add_automatic_requests(tmp_path, monkeypatch):
    requested = []
    pages = {
        "/": ("200 OK", "text/html", b'<script src="/app.js"></script>'),
        "/app.js": (
            "200 OK",
            "application/javascript",
            b'fetch("relative/api"); xhr.open("POST", "relative/write"); '
            b'import x from "./relative/module.js";',
        ),
    }
    fake_tools(monkeypatch, b"", behaviour=site(pages, requested))
    result = web(tmp_path / "w", "--check-references")
    assert result.exit_code == 0, (result.output, result.exception)
    # Scripts are never downloaded, so nothing they declare can lead to a request either.
    assert "/app.js" not in [path for _, path in requested]
    assert not {"/relative/api", "/relative/write", "/relative/module.js"} & {
        path for _, path in requested
    }


def test_web_intelligence_reaches_all_views_and_reports(tmp_path):
    root = lab.populate(tmp_path / "work", runs=False)
    body = (
        b'<meta name="generator" content="Drupal 10.2.1">'
        b'<script src="/static/app.js"></script><a href="/future">link</a>'
        b'<form action="/login" method="post"><input name="user"></form>'
    )
    lab.web(
        root,
        f"http://{TARGET}:80/info",
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\nSet-Cookie: session=secret; HttpOnly\r\n\r\n" + body,
    )
    js = b'/*! jQuery v3.7.1 | license */\nfetch("./api/items?token=secret");'
    lab.web(
        root,
        f"http://{TARGET}:80/static/app.js",
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + js,
    )
    lab.web(
        root,
        f"http://{TARGET}:80/search?limit=7",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>search</p>",
    )
    found = build(root, TARGET).web[0]
    assert any(f.name == "jQuery" and f.state == "confirmed" for f in found.content.technologies)
    assert any(f.name == "user" and f.state == "declared" for f in found.content.parameter_facts)
    assert any(f.name == "limit" and f.state == "observed" for f in found.content.parameter_facts)
    for args in (("map",), ("summary", "--all"), ("target", "show", TARGET)):
        shown = invoke([*args, "-w", str(root)])
        assert shown.exit_code == 0, (args, shown.output, shown.exception)
        assert "Drupal" in shown.output and "jQuery" in shown.output
        assert "confirmed" in shown.output and "probable" in shown.output
    output = report(root, TARGET, language="en")
    assert "Information the site declares" in output and "Drupal" in output
    assert "jQuery" in output
    assert "Referenced, not requested" in output and "/future" in output
    assert "secret" not in output
