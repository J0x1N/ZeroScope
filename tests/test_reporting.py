import re
import sqlite3
from contextlib import closing
from dataclasses import replace
from html import unescape
from pathlib import Path

import overview_data as synthetic
import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError, Observations, ServiceObservation
from zeroscope.core.workspace import init_workspace
from zeroscope.parsers import curl, gobuster, nmap
from zeroscope.reporting.audit import read_events, record_event
from zeroscope.reporting.reports import BEGIN, END, export_obsidian, md, report, write_managed
from zeroscope.storage.database import DATABASE


def test_report_legacy_import_and_integrity(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = Path(__file__).parent / "fixtures" / "nmap.xml"
    result = CliRunner().invoke(app, ["import", "nmap", str(source), "-w", str(root)])
    assert result.exit_code == 0, result.output
    output = report(root)
    assert "Evidencias y referencias" in output
    assert "| verificada |" in output
    assert "Alcance y cobertura" in output
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        connection.execute("UPDATE imports SET original = ?", (b"altered",))
    assert "| ERROR |" in report(root)
    assert "Descriptive report" in report(root, language="en")


def test_report_starts_with_incidents_and_links_evidence_without_rewriting_it(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        before = tuple(connection.iterdump())
        events = read_events(root)
        document = report(root, synthetic.TARGET, language="en")
        assert tuple(connection.iterdump()) == before
    assert read_events(root) == events
    assert re.findall(r"^## (.+)$", document, re.M) == [
        "Executive summary",
        "Ports and services",
        "Web enumeration",
        "Service details",
        "Key findings",
        "Scope and coverage",
        "Incomplete operations",
        "Evidence and references",
        "Limitations",
    ]
    assert "HTTP Server \\#7" in document and "product/version declared" in document
    assert "3 failed requests" in document and "coverage" in document
    assert "scan --udp" not in document and "not run 2" not in document
    anchors = re.findall(r'<a id="evidence-(\d+)"></a>', document)
    links = re.findall(r"\[#(\d+)\]\(#evidence-(\d+)\)", document)
    assert links and len(set(anchors)) == len(anchors) == 11
    assert all(label == identifier and identifier in anchors for label, identifier in links)
    assert "Imported port records" not in document and "Service query responses" not in document
    assert "OSCP+" in document and "may lack original output" in document


def test_report_omits_empty_chapters_and_sensitive_http_values(tmp_path):
    root = init_workspace(tmp_path / "work")
    empty = report(root, language="en")
    assert re.findall(r"^## (.+)$", empty, re.M) == ["Executive summary", "Limitations"]
    synthetic.web(
        root,
        f"http://{synthetic.TARGET}/admin?ordinary=private-query",
        b"HTTP/1.1 302 Found\r\n"
        b"Location: /next?ordinary=private-redirect\r\n"
        b"Authorization: opaque-credential\r\nSet-Cookie: sid=opaque-cookie\r\n"
        b'WWW-Authenticate: Basic realm="private-realm"\r\n'
        b"Content-Type: text/html\r\n\r\n",
        headers_only=True,
    )
    synthetic.web(
        root,
        f"http://{synthetic.TARGET}/login?ordinary=private-login",
        b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="private-realm"\r\n\r\n',
        headers_only=True,
    )
    document = report(root, language="en")
    for private in (
        "private-query",
        "private-redirect",
        "private-login",
        "opaque-credential",
        "opaque-cookie",
        "private-realm",
    ):
        assert private not in document
    assert "/next" in document and "[#1](#evidence-1)" in document


def test_obsidian_uses_semantic_callouts_and_preserves_ordinary_markdown(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    vault = tmp_path / "vault"
    vault.mkdir()
    overview = export_obsidian(root, vault, None, "en")
    assert overview.parent.name == synthetic.TARGET
    decorated = overview.read_text(encoding="utf-8")
    assert "> [!success] Confirmed" in decorated
    assert "> [!warning] Incomplete or tentative" in decorated
    assert "> [!warning] Incomplete coverage" in decorated
    assert "> [!info] References" in decorated
    assert "> [!note] Reading this report" in decorated
    assert "> [!danger]" not in decorated
    assert "| 🟢 Protocol confirmed |" in decorated and "| ⚪ Port label |" in decorated
    assert "\x1b" not in decorated and "<style" not in decorated

    # Hashes and per-import rows live in the manifest; the body links to them.
    manifest = (overview.parent / "Evidence" / "manifest.md").read_text(encoding="utf-8")
    hashes = re.findall(r"\b[0-9a-f]{64}\b", decorated)
    assert not hashes and len(re.findall(r"\b[0-9a-f]{64}\b", manifest)) >= 11
    assert "[#2](Evidence/manifest.md#evidence-2)" in decorated
    assert '<a id="evidence-2"></a>#2' in manifest
    assert "11/11 imports verified by SHA-256" in decorated

    plain = report(root, language="en")
    assert "[!" not in plain and "| Protocol confirmed |" in plain and "| OK |" in plain
    assert not re.findall(r"\b[0-9a-f]{64}\b", plain)
    with closing(sqlite3.connect(root / DATABASE)) as connection, connection:
        connection.execute("UPDATE imports SET original = ? WHERE id = 4", (b"altered",))
    changed = report(root, language="en", obsidian=True, evidence_href="Evidence/manifest.md")
    assert "> [!danger] Errors and incidents" in changed
    assert "> [!danger] Integrity error" in changed and "| 🔴 ERROR |" in changed

    record_event(
        root,
        {
            "operation": "run-summary",
            "target": synthetic.TARGET,
            "outcome": "failed",
            "steps": [{"step": "Synthetic operation", "status": "failed", "detail": "Test error"}],
        },
    )
    changed = report(root, language="en", obsidian=True)
    assert "> [!danger] Operations with errors" in changed
    assert "| 🔴 failed | Synthetic operation | Test error |" in changed


def test_managed_notes_and_unmanaged_files(tmp_path):
    path = tmp_path / "note.md"
    write_managed(path, "first")
    path.write_text("manual before\n" + path.read_text() + "manual after\n")
    write_managed(path, "second")
    text = path.read_text()
    assert "manual before" in text and "manual after" in text
    assert text.count(BEGIN) == text.count(END) == 1
    assert "second" in text and "first" not in text
    path.write_text("someone else's document")
    with pytest.raises(ImportDataError):
        write_managed(path, "replacement")
    assert path.read_text() == "someone else's document"


def test_escaping_and_vault_paths(tmp_path):
    assert "<script>" not in md("<script>|\n[click](evil)")
    assert "\\|" in md("a|b")
    root = init_workspace(tmp_path / "work")
    vault = tmp_path / "vault"
    vault.mkdir()
    destination = export_obsidian(root, vault, None, "es")
    assert destination.resolve().is_relative_to(vault.resolve())
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, "../../escape", "es")


def test_cli_report_export(tmp_path):
    root = init_workspace(tmp_path / "work")
    output = tmp_path / "report.md"
    result = CliRunner().invoke(app, ["report", "export", "--output", str(output), "-w", str(root)])
    assert result.exit_code == 0, result.output
    assert "Informe descriptivo" in output.read_text(encoding="utf-8")


def table_cells(document: str) -> list[list[list[str]]]:
    """Every table of a Markdown document as rows of cells, without the header separator."""
    tables, current = [], []
    for line in document.splitlines() + [""]:
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split(" | ")]
            if not all(set(cell) <= {"-", " "} for cell in cells):
                current.append(cells)
        elif current:
            tables.append(current)
            current = []
    return tables


def test_every_path_is_listed_even_when_answers_repeat(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    document = report(root, language="en")
    web = document.split("## Web enumeration", 1)[1].split("\n## ", 1)[0]
    same = [line for line in web.splitlines() if "4242 bytes" in line]
    assert len(same) == 8
    assert all(
        f"| /page{number:02d} |" in row and "ambiguous" in row for number, row in enumerate(same)
    )
    forbidden = [line for line in web.splitlines() if "HTTP 403" in line]
    assert "### 403 responses" in web and len(forbidden) == 2
    assert any(r"/\.htaccess" in row for row in forbidden)
    assert any("/backup" in row for row in forbidden)
    assert any(
        "Referenced, not requested" in line and "/sitemap" in line for line in web.splitlines()
    )
    assert "robots\\.txt | Disallow /admin/" in web and "text/html" in web


def test_spanish_report_translates_states_and_keeps_technical_names(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    document = report(root)
    for spanish in ("verificado", "ambiguo", "inaccesible", "pendiente", "parcial", "incompleta"):
        assert spanish in document
    assert "abierto" in document and "Protocolo confirmado" in document
    cells = {cell for table in table_cells(document) for row in table for cell in row}
    for english in ("open", "verified", "partial", "incomplete", "skipped", "pending", "OK"):
        assert english not in cells, english
    for technical in (r"tcp\-basic", "nginx", "HTTP Server", "vsFTPd", r"content\-type", "SMB2"):
        assert any(technical in cell for cell in cells) or technical in document
    english = report(root, language="en")
    english_cells = {cell for table in table_cells(english) for row in table for cell in row}
    assert {"open", "Protocol confirmed", "partial"} & english_cells


def test_tables_never_have_empty_rows_or_columns_and_empty_chapters_are_omitted(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    for language in ("es", "en"):
        for document in (
            report(root, language=language),
            report(root, language=language, obsidian=True, evidence_href="Evidence/manifest.md"),
        ):
            for table in table_cells(document):
                header, *rows = table
                assert rows
                for column in range(len(header)):
                    assert any(row[column] not in {"—", ""} for row in rows), (table[0], column)
                assert not any(all(cell in {"—", ""} for cell in row) for row in rows)
            headings = re.findall(r"^## (.+)$", document, re.M)
            for heading in headings:
                body = document.split(f"## {heading}\n", 1)[1].split("\n## ", 1)[0].strip()
                assert body, heading
    empty = report(init_workspace(tmp_path / "empty"), language="en")
    assert re.findall(r"^## (.+)$", empty, re.M) == ["Executive summary", "Limitations"]


def test_summary_separates_confirmed_incomplete_and_failed_without_repeating_tables(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    document = report(root, language="en", obsidian=True)
    summary = document.split("## Executive summary", 1)[1].split("\n## ", 1)[0]
    assert "[!success] Confirmed" in summary and "[!warning] Incomplete or tentative" in summary
    assert "[!danger]" not in summary
    assert "5 of 6 recorded open ports with a protocol confirmed" in summary
    assert "22/tcp SSH OpenSSH" in summary and "|" not in summary
    record_event(
        root,
        {
            "operation": "run-summary",
            "target": synthetic.TARGET,
            "outcome": "failed",
            "steps": [{"step": "Synthetic operation", "status": "failed", "detail": "Test error"}],
        },
    )
    failed = report(root, language="en", obsidian=True)
    summary = failed.split("## Executive summary", 1)[1].split("\n## ", 1)[0]
    assert "[!danger] Errors and incidents" in summary and "1 failed operation." in summary


def test_label_translation_is_exact_and_never_invents_a_statement():
    from zeroscope.reporting import labels

    assert (
        labels.state("partial", True) == "parcial" and labels.state("partial", False) == "partial"
    )
    assert labels.state("something new", True) == "something new"
    assert (
        labels.operation("skipped", True) == "omitida"
        and labels.state("skipped", True) == "omitido"
    )
    assert labels.operation("partial", True) == "parcial"
    assert labels.gap("2 open ports without an identified service", True) == (
        "2 puertos abiertos sin servicio identificado"
    )
    assert labels.gap("1 step did not finish", True) == "1 paso sin terminar"
    assert labels.gap("TCP: 16 of 65535 ports", True) == "TCP: 16 de 65535 puertos"
    assert labels.gap("an unexpected sentence", True) == "an unexpected sentence"
    assert labels.gap("UDP not scanned", False) == "UDP not scanned"
    assert labels.reason("gobuster; 3 failed requests", True) == "gobuster; 3 solicitudes fallidas"
    assert labels.reason("not selected", True) == "no seleccionada"
    assert labels.reason(None, True) is None
    title = "TLS certificate on tcp/443: CN lab.test; subject equals issuer"
    assert labels.title(title, True) == (
        "Certificado TLS en tcp/443: CN lab.test; el sujeto coincide con el emisor"
    )
    assert labels.title(title, False) == title and labels.title("free text", True) == "free text"


def _web_rows(document: str) -> list[str]:
    web = document.split("## Web enumeration", 1)[1].split("\n## ", 1)[0]
    return [line for line in web.splitlines() if line.startswith("|")]


def test_no_path_or_reference_is_dropped_from_a_long_group(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    origin = f"http://{synthetic.TARGET}:80"
    many = "".join(f"long{n:02d}      (Status: 200) [Size: 77]\n" for n in range(21)).encode()
    import_id = synthetic.store(
        root, "gobuster", many, origin + "#many", gobuster.parse(many, origin)
    )
    document = report(root, language="en")
    rows = [row for row in _web_rows(document) if "/long" in row]
    assert len(rows) == 21
    for n in range(21):
        assert sum(f"/long{n:02d}" in row for row in rows) == 1
    assert "more)" not in document and "más)" not in document
    # Every row of the group keeps the import it came from.
    assert all(f"#{import_id}" in row for row in rows)


def test_records_from_different_imports_never_share_a_row(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    origin = f"http://{synthetic.TARGET}:80"
    ids = []
    for label_, name in (("first", "sharedaa"), ("second", "sharedbb")):
        data = f"{name}      (Status: 200) [Size: 9]\n".encode()
        ids.append(
            synthetic.store(
                root, "gobuster", data, f"{origin}#{label_}", gobuster.parse(data, origin)
            )
        )
    rows = _web_rows(report(root, language="en"))
    one = [row for row in rows if "/sharedaa" in row]
    two = [row for row in rows if "/sharedbb" in row]
    assert len(one) == 1 and len(two) == 1 and one != two
    assert f"#{ids[0]}" in one[0] and f"#{ids[1]}" not in one[0]
    assert f"#{ids[1]}" in two[0] and f"#{ids[0]}" not in two[0]


def test_paths_that_differ_only_in_an_omitted_query_stay_counted(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    origin = f"http://{synthetic.TARGET}:80"
    data = b"item?id=1      (Status: 200) [Size: 5]\nitem?id=2      (Status: 200) [Size: 5]\n"
    synthetic.store(root, "gobuster", data, origin + "#query", gobuster.parse(data, origin))
    rows = [
        row
        for row in _web_rows(report(root, language="en"))
        if "/item" in row and "HTTP 200" in row
    ]
    assert len(rows) == 1
    assert (
        "?id" not in rows[0] and "| /item | HTTP 200 · 5 bytes ×2 |" in rows[0]
    )  # two records, query still omitted


def test_the_same_path_with_a_different_outcome_is_not_merged(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    origin = f"http://{synthetic.TARGET}:80"
    data = (
        b"twin      (Status: 200) [Size: 10]\n"
        b"twin      (Status: 403) [Size: 10]\n"
        b"twin2      (Status: 200) [Size: 11]\n"
    )
    synthetic.store(root, "gobuster", data, origin + "#twin", gobuster.parse(data, origin))
    rows = [row for row in _web_rows(report(root, language="en")) if "/twin" in row]
    assert len(rows) == 3
    assert any("HTTP 403" in row for row in rows) and any("10 bytes" in row for row in rows)
    assert any("11 bytes" in row for row in rows)


def test_inventory_keeps_non_open_ports_and_labels_declared_versions(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    document = report(root, language="en")
    inventory = document.split("## Ports and services", 1)[1].split("\n## ", 1)[0]
    assert "| Port | Protocol | State | Service | Product | Version | Identification |" in inventory
    assert "| 25 | tcp | closed |" in inventory
    assert "| 110 | tcp | filtered |" in inventory
    ssh = next(row for row in inventory.splitlines() if "| 22 | tcp |" in row)
    assert "OpenSSH" in ssh and "product/version declared" in ssh and "[#2]" in ssh
    details = document.split("## Service details", 1)[1].split("\n## ", 1)[0]
    assert len(re.findall(r"^### \d+/tcp", details, re.M)) == len(synthetic.OPEN)


def test_web_methods_and_repeated_cookie_declarations_keep_all_evidence(tmp_path):
    root = synthetic.populate(tmp_path / "work", runs=False)
    origin = f"http://{synthetic.TARGET}:80"
    path = "/account/"
    body = b"HTTP/1.1 200 OK\r\nSet-Cookie: synthetic=opaque-one; HttpOnly\r\n\r\n"
    ids = []
    for method, raw in (("HEAD", body), ("GET", body.replace(b"opaque-one", b"opaque-two"))):
        observations = curl.parse(raw, origin + path, headers_only=method == "HEAD")
        observations.resources = [
            replace(row, method=method, size=None) for row in observations.resources
        ]
        ids.append(synthetic.store(root, "curl", raw, f"{origin + path}#{method}", observations))
    synthetic.web(root, origin + "/gone", b"HTTP/1.1 404 Not Found\r\n\r\n", headers_only=True)
    document = report(root, language="en")
    rows = _web_rows(document)
    route = [row for row in rows if "| /account/ |" in row]
    assert len(route) == 1 and "GET / HEAD HTTP 200" in route[0]
    cookie = [row for row in rows if r"synthetic \(HttpOnly" in row]
    assert len(cookie) == 1
    assert all(
        f"[#{identifier}]" in route[0] and f"[#{identifier}]" in cookie[0] for identifier in ids
    )
    assert "opaque-one" not in document and "opaque-two" not in document
    assert "### Directories" in document and "### 404 and 410 responses" in document
    assert any("/gone" in row and "HTTP 404" in row for row in rows)


def test_imported_udp_reports_port_states_and_keeps_query_transports_separate(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = (
        '<nmaprun><scaninfo protocol="udp" services="50-54,160-162"/>'
        f'<host><status state="up"/><address addr="{synthetic.TARGET}" addrtype="ipv4"/>'
        '<ports><extraports state="closed" count="4"/>'
        '<port protocol="udp" portid="53"><state state="open"/>'
        '<service name="domain" method="probed" product="Synthetic DNS" version="1.2"/></port>'
        '<port protocol="udp" portid="161"><state state="open|filtered"/>'
        '<service name="snmp" method="probed" product="Reported SNMP" version="2"/></port>'
        '<port protocol="udp" portid="162"><state state="filtered"/></port>'
        '<port protocol="udp" portid="160"><state state="unknown"/></port>'
        '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()
    identifier = synthetic.store(root, "nmap", xml, "legacy-udp", nmap.parse(xml))
    response = synthetic.store(
        root,
        "dns",
        b"stored replies",
        "legacy-query",
        Observations(
            services=[
                ServiceObservation(
                    synthetic.TARGET,
                    53,
                    "dns-answer",
                    [("answer", "udp evidence")],
                    transport="udp",
                ),
                ServiceObservation(
                    synthetic.TARGET, 53, "dns-answer", [("answer", "tcp evidence")]
                ),
                ServiceObservation(
                    synthetic.TARGET, 137, "netbios-status", [("name", "lab-node")], transport="udp"
                ),
                ServiceObservation(
                    synthetic.TARGET, 161, "snmp-engine", [("engine", "fixture")], transport="udp"
                ),
            ]
        ),
    )
    document = report(root, synthetic.TARGET, language="en")
    assert "| udp | 1 | 0 | 1 | 1 | 1 |" in document
    assert "UDP coverage is limited to the ranges of each import" in document
    assert r"| udp | 50\-54,160\-162 | 8 | 65527 | 1 | 4 | 1 | 1 | 1 |" in document
    assert "Manual review.** 1 open or filtered UDP port" in document
    ambiguous = next(row for row in document.splitlines() if "| 161 | udp |" in row)
    assert r"open\|filtered" in ambiguous and "| Tentative |" in ambiguous
    assert "Reported SNMP" not in ambiguous and "Reported SNMP" in document
    assert "53/udp · dns" in document and "Synthetic DNS" in document
    assert "udp evidence" in document and "tcp evidence" in document
    assert "| 53/tcp |" in document and "| 137/udp |" in document and "| 161/udp |" in document
    assert f"[#{identifier}](#evidence-{identifier})" in document
    assert f"[#{response}](#evidence-{response})" in document


def test_udp_scope_when_coverage_is_incomplete_and_another_host_has_collapsed_states(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = (
        '<nmaprun><scaninfo protocol="udp" services="53-54"/>'
        f'<host><status state="up"/><address addr="{synthetic.TARGET}" addrtype="ipv4"/>'
        '<ports><port protocol="udp" portid="53"><state state="open"/></port></ports></host>'
        '<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>'
        '<ports><extraports state="closed" count="2"/></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()
    synthetic.store(root, "nmap", xml, "multi-host-udp", nmap.parse(xml))
    document = report(root, synthetic.TARGET, language="en")
    assert r"| udp | 53\-54 | Unknown | 65533 | 1 | 0 | 0 | 0 | 0 |" in document


def test_http_404_is_observed_and_same_path_variants_keep_their_own_sources(tmp_path):
    root = init_workspace(tmp_path / "work")
    url = f"http://{synthetic.TARGET}/mixed/"
    imports = []
    for method, status, size in (("HEAD", 404, None), ("GET", 200, 1), ("GET", 200, 2)):
        data = f"HTTP/1.1 {status} Synthetic\r\n\r\n".encode() + b"x" * (size or 0)
        obs = curl.parse(data, url, headers_only=method == "HEAD")
        obs.resources = [replace(row, method=method) for row in obs.resources]
        imports.append(synthetic.store(root, "curl", data, url + f"#{method}-{size}", obs))
    rendered = report(root, language="en")
    rows = [row for row in _web_rows(rendered) if "| /mixed/ |" in row]
    assert len(rows) == 3
    for status, identifier in zip(("HEAD HTTP 404", "1 bytes", "2 bytes"), imports):
        outcome = next(row for row in rows if status in row)
        assert f"[#{identifier}]" in outcome
        assert all(f"[#{other}]" not in outcome for other in imports if other != identifier)
    missing = next(row for row in rows if "HEAD HTTP 404" in row)
    assert "Observed 404" in missing and "absent" not in missing
    assert "resource's existence under other conditions undetermined" in unescape(rendered)
