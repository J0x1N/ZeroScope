"""The overview model: what is shown, where it came from and what it never claims."""

import re
import sqlite3
from contextlib import closing

import overview_data as data
import pytest

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import init_workspace
from zeroscope.overview.build import build
from zeroscope.overview.model import HIGHLIGHT_ORDER, PROVENANCE
from zeroscope.parsers import nmap
from zeroscope.storage.database import DATABASE


@pytest.fixture
def root(tmp_path):
    return data.populate(tmp_path / "work")


@pytest.fixture
def overview(root):
    return build(root)


def row(overview, number):
    return next(item for item in overview.ports if item.number == number)


def test_target_run_and_scope(overview):
    assert overview.target == data.TARGET
    assert overview.run.profile == "tcp-basic" and overview.run.outcome == "partial"
    assert overview.run.seconds == 102.4
    assert "authorized by the explicit command" in overview.run.scope


def test_port_statistics_use_the_latest_scan_and_its_coverage(overview):
    stats = overview.stats
    assert (stats.open, stats.closed, stats.filtered, stats.other) == (6, 8, 2, 0)
    assert stats.scanned == 16 and stats.profile == "tcp-basic"
    assert [item.number for item in overview.open_ports] == list(data.OPEN)


def test_confirmed_identifications_are_kept_apart_from_port_labels(overview):
    ssh, http, rdp = row(overview, 22), row(overview, 80), row(overview, 3389)
    assert (ssh.confirmed, ssh.product, ssh.version, ssh.source) == (
        True,
        "OpenSSH",
        "9.6p1",
        "banner",
    )
    assert (http.confirmed, http.product, http.version) == (True, "Apache", "2.4.58")
    assert row(overview, 443).source == "HTTP + TLS"
    assert row(overview, 445).service == "smb2" and row(overview, 445).source == "SMB2"
    assert (rdp.confirmed, rdp.service, rdp.source) == (False, "ms-wbt-server", "port label")
    assert overview.confirmed == 5 and overview.labelled == 1


def test_web_origins_group_rows_and_identical_answers(overview):
    origin = next(item for item in overview.web if item.port == 80)
    assert origin.server == "Apache/2.4.58 (Ubuntu)" and origin.title == "Fictional Company Portal"
    assert "generator: WordPress 6.4.2" in origin.technologies
    assert "X-Powered-By: PHP/8.2.12" in origin.technologies
    assert origin.allow == "GET, POST, OPTIONS, PUT"
    assert ("Disallow", "/admin/") in origin.robots
    found = {(item.path, item.method): item for item in origin.rows}
    assert found[("/admin", "GET")].redirect == "http://192.0.2.10/admin/"
    assert found[("/", "HEAD")].size == "-" and found[("/", "GET")].size != "-"
    assert origin.same_response == [("200", "4242", 8)]
    # The eight identical answers are one group, not eight rows.
    assert not any(item.path.startswith("/page") for item in origin.rows)


def test_protocol_blocks_report_what_the_server_returned(overview):
    blocks = {(item.protocol, item.port): item for item in overview.blocks}
    assert {key[0] for key in blocks} == {"FTP", "SSH", "TLS", "SMB2"}
    tls = dict(blocks[("TLS", 443)].lines)
    assert tls["subject"].endswith("CN=lab.test") and "same as subject" in tls["issuer"]
    assert tls["names"].startswith("DNS:lab.test")
    assert tls["key"] == "RSA 2048 bit; signed with sha256WithRSA"
    assert len(tls["SHA-256"]) == 64
    assert dict(blocks[("SMB2", 445)].lines)["dialect"] == "SMB 3.1.1"


def test_certificate_names_are_declarations_and_never_widen_the_scope(root, overview):
    names = " ".join(line for block in overview.blocks for _, line in block.lines)
    assert "IP:10.0.0.5" in names  # shown...
    assert overview.stats.open == 6
    # ...but not recorded as a target, a host name or anything that could be queried.
    other = build(root, data.TARGET)
    assert other.target == data.TARGET
    with pytest.raises(ImportDataError, match="Target not found"):
        build(root, "10.0.0.5")


def test_highlights_are_ordered_by_kind_and_deterministic(root, overview):
    order = [HIGHLIGHT_ORDER.index(item.kind) for item in overview.highlights]
    assert order == sorted(order)
    assert build(root).highlights == overview.highlights
    titles = [item.title for item in overview.highlights]
    assert len(titles) == len(set(titles))


def test_highlights_make_no_claim_of_vulnerability_severity_or_score(overview):
    text = " ".join(f"{item.title} {item.why} {item.source}" for item in overview.highlights)
    assert not re.search(r"(?i)vulnerab|exploit|critical|severity|cvss|score|confidence", text)
    for item in overview.highlights:
        assert item.source and item.why  # every item says why it matters and where it came from


def test_highlight_content(overview):
    titles = " | ".join(item.title for item in overview.highlights)
    assert "FTP banner on tcp/21 declares vsFTPd 3.0.5" in titles
    assert "HTTP server on tcp/80 declares Apache/2.4.58 (Ubuntu)" in titles
    assert "/admin on tcp/80: HTTP 301 -> http://192.0.2.10/admin/" in titles
    assert "asks for authentication" in titles and "robots.txt on tcp/80 lists 3 entries" in titles
    assert "8 paths on tcp/80 answered HTTP 200 with the same size (4242 bytes)" in titles
    assert "sets cookie 'PHPSESSID'" in titles and "topsecretvalue" not in titles
    assert "only a port-table label: 3389 (ms-wbt-server)" in titles
    assert {"banner", "web-found", "auth", "robots", "cert", "variant", "incomplete"} <= {
        item.kind for item in overview.highlights
    }


def test_coverage_says_what_ran_what_did_not_and_why(overview):
    steps = {item.step: item for item in overview.coverage}
    assert steps["nmap tcp-basic"].status == "completed"
    assert steps["gobuster http://192.0.2.10:80"].status == "partial"
    assert steps["greeting tcp/3389"].status == "skipped"
    assert steps["TCP ports beyond tcp-basic"].status == "not run"
    assert overview.not_applicable == ("ldap", "dns")


def test_evidence_counts_and_verifies_every_import(overview):
    evidence = overview.evidence
    assert (evidence.imports, evidence.verified, evidence.damaged) == (11, 11, ())
    assert evidence.audit_records == 2 and len(evidence.refs) == 6
    assert all(len(sha) == 8 for _, _, sha in evidence.refs)  # short references, not full hashes


def test_verification_count_uses_the_same_target_scope_as_the_import_count(root):
    foreign = "192.0.2.11"
    data.web(root, f"http://{foreign}/", b"HTTP/1.1 200 OK\r\n\r\n")
    evidence = build(root, foreign).evidence
    assert (evidence.imports, evidence.verified, evidence.damaged) == (1, 1, ())


def test_a_damaged_original_is_reported_as_an_integrity_failure(root):
    with closing(sqlite3.connect(root / DATABASE)) as conn, conn:
        conn.execute("UPDATE imports SET original = X'00' WHERE id = 3")
    assert build(root).evidence.damaged == (3,)


def test_without_zeroscope_runs_the_data_still_shows_with_honest_scope(tmp_path):
    root = data.populate(tmp_path / "work", runs=False)
    overview = build(root)
    assert overview.run.profile is None and overview.run.outcome is None
    assert "no ZeroScope run recorded" in overview.run.scope
    assert overview.coverage == [] and len(overview.open_ports) == 6


def test_an_older_open_port_that_a_newer_scan_covers_is_flagged_historical(root):
    xml = (
        '<nmaprun scanner="nmap"><scaninfo type="connect" protocol="tcp" services="1-1000"/>'
        f'<host><status state="up"/><address addr="{data.TARGET}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" method="table" conf="3"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()
    newer = data.store(root, "nmap", xml, "zeroscope:port-label:tcp-common", nmap.parse(xml))
    overview = build(root)
    stale = row(overview, 21)
    assert stale.state == "open" and stale.stale_by == newer
    assert any("tcp/21" in note and f"#{newer}" in note for note in overview.footnotes)
    assert any(
        item.kind == "contradiction" and "tcp/21" in item.title for item in overview.highlights
    )
    assert row(overview, 22).stale_by is None


def test_label_that_contradicts_the_protocol_is_flagged(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = data.nmap_xml(open_ports=(22,), filtered=())
    data.store(root, "nmap", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml))
    data.greeting(root, 22, b"220 (vsFTPd 3.0.5)\r\n")
    overview = build(root)
    assert any(item.kind == "contradiction" for item in overview.highlights)
    assert row(overview, 22).service == "FTP" and row(overview, 22).confirmed


def test_hostile_server_text_is_kept_as_data(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = data.nmap_xml(open_ports=(21,), filtered=())
    xml = xml.replace(b'portid="21"', b'portid="2222"')
    data.store(root, "nmap", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml))
    data.greeting(root, 2222, b"220 \x1b[2Jowned\x07 ESMTP Postfix\r\n")
    overview = build(root)
    # The values are stored as received; the terminal layer is what neutralizes them.
    assert overview.open_ports[0].product == "Postfix"


def test_empty_and_ambiguous_workspaces_have_clear_errors(tmp_path):
    empty = init_workspace(tmp_path / "empty")
    with pytest.raises(ImportDataError, match="No target is recorded yet"):
        build(empty)
    root = data.populate(tmp_path / "work")
    xml = data.nmap_xml().replace(data.TARGET.encode(), b"192.0.2.11")
    data.store(root, "nmap", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml))
    with pytest.raises(ImportDataError, match="Several targets are recorded"):
        build(root)
    assert build(root, "192.0.2.11").target == "192.0.2.11"


def test_provenance_vocabulary_is_small_and_free_of_scores():
    assert set(PROVENANCE) == {"confirmed", "declared", "label", "tool", "historical"}
    assert not re.search(r"(?i)score|severity|%", " ".join(PROVENANCE.values()))
