"""The terminal overview: layout at several widths, colour only as emphasis, safe text."""

import copy
import io
import re
import sqlite3
from contextlib import closing
from dataclasses import replace

import overview_data as data
import pytest
from rich.console import Console
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.overview.build import build
from zeroscope.storage.database import DATABASE
from zeroscope.ui import live
from zeroscope.ui import overview as view


@pytest.fixture(autouse=True)
def terminal_environment(monkeypatch):
    """These rendering tests explicitly request a color-capable terminal."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")


ANSI = re.compile(r"\x1b\[[0-9;]*m")
SECTIONS = (
    "EXECUTIVE SUMMARY",
    "KEY HIGHLIGHTS",
    "PORTS AND SERVICES",
    "WEB ENUMERATION",
    "OPERATIONS",
    "EVIDENCE AND AUDIT",
)


@pytest.fixture(scope="module")
def overview(tmp_path_factory):
    return build(data.populate(tmp_path_factory.mktemp("ui") / "work"))


def sgr(text: str) -> set[str]:
    """Every style code Rich put in the text."""
    found = re.findall(r"\x1b\[([0-9;]*)m", text)
    return {part for sequence in found for part in sequence.split(";")}


def overview_copy(overview):
    return copy.deepcopy(overview)


def draw(overview, width, *, color=False, **options) -> str:
    out = io.StringIO()
    console = Console(
        file=out,
        width=width,
        force_terminal=color,
        color_system="standard" if color else None,
        legacy_windows=False,
    )
    view.render(console, overview, **options)
    return out.getvalue()


@pytest.mark.parametrize("width", [40, 50, 64, 80, 96, 120, 200])
def test_every_section_fits_every_width(overview, width):
    text = draw(overview, width, status="partial")
    limit = min(width, view.MAX_WIDTH)
    assert max(len(line.rstrip()) for line in text.splitlines()) <= limit
    for title in SECTIONS:
        assert title in text
    details = draw(overview, width, status="partial", show_all=True)
    assert max(len(line.rstrip()) for line in details.splitlines()) <= limit
    assert "OTHER PROTOCOLS" in details and "ENUMERATION COVERAGE" in details
    assert "OTHER PROTOCOLS" not in text and "ENUMERATION COVERAGE" not in text
    assert "ZEROSCOPE" in text and "partial" in text and data.TARGET in text


def test_slogan_version_and_status_are_in_the_first_lines(overview):
    head = "\n".join(draw(overview, 100, status="running").splitlines()[:3])
    assert "Discover. Enumerate. Understand." in head and "running" in head and " v" in head


def test_redirected_output_has_no_escape_sequences(overview):
    assert "\x1b" not in draw(overview, 100)


@pytest.mark.parametrize("width", [50, 80, 120])
def test_colour_adds_emphasis_but_no_information(overview, width):
    coloured = draw(overview, width, color=True)
    assert "\x1b[" in coloured
    assert ANSI.sub("", coloured) == draw(overview, width)


def test_colour_is_used_for_its_documented_meanings(overview):
    coloured = draw(overview, 120, color=True, status="partial")
    codes = {
        part
        for sequence in re.findall(r"\x1b\[([0-9;]*)m", coloured)
        for part in sequence.split(";")
    }
    # green = completed or confirmed, cyan = structure, yellow = worth a look, 2 = secondary grey
    assert {"32", "36", "33", "2"} <= codes
    assert "31" not in codes  # nothing in this workspace is a real error, so nothing is red


def test_a_plain_console_gets_ascii_only_symbols(overview):
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", write_through=True)
    console = Console(file=stream, width=100, force_terminal=False, legacy_windows=False)
    view.render(console, overview, status="completed")
    text = raw.getvalue().decode("ascii")  # would raise on any non-ASCII byte
    assert "PORTS AND SERVICES" in text and "[" not in text.split("KEY HIGHLIGHTS")[0]


def test_highlights_are_limited_and_the_rest_is_one_command_away(overview):
    assert len(overview.highlights) > view.HIGHLIGHTS_SHOWN
    short = draw(overview, 120)
    assert re.search(r"\d+ more: zeroscope summary --all", short)
    assert "more: zeroscope summary --all" not in draw(overview, 120, show_all=True)
    assert "OTHER PROTOCOLS" in draw(overview, 120, show_all=True)


def test_inventory_in_the_summary_hides_closed_ports_and_counts_them(overview):
    text = draw(overview, 120)
    assert "3389/tcp" in text and "25/tcp" not in text
    assert "Not open: 8 closed" in text and "2 filtered" in text and "zeroscope inventory" in text


def test_confirmed_services_and_labels_look_different(overview):
    text = draw(overview, 120)
    assert re.search(r"22/tcp\s+open\s+SSH\s+OpenSSH\s+9\.6p1\s+Protocol confirmed", text)
    assert "declared by banner #2" in " ".join(text.split())
    assert re.search(r"3389/tcp\s+open\s+ms-wbt-server\?\s+-\s+-\s+Port label", text)


def test_tentative_and_tool_reported_services_keep_distinct_statuses(overview):
    observed = overview_copy(overview)
    ssh = next(row for row in observed.ports if row.number == 22)
    ssh.source = "Nmap probe + TLS"
    ssh.product_source = None
    tentative = next(row for row in observed.ports if row.number == 3389)
    tentative.service = None
    tentative.tentative = "rdp"
    text = " ".join(draw(observed, 50).split())
    assert "Nmap reported | Nmap probe + TLS" in text
    assert "rdp? (tentative)" in text and "Tentative" in text
    assert "Protocol confirmed | Nmap probe + TLS" not in text


def test_color_highlights_states_without_coloring_their_provenance(overview):
    observed = overview_copy(overview)
    ssh = next(row for row in observed.ports if row.number == 22)
    tentative = next(row for row in observed.ports if row.number == 3389)
    tentative.service = None
    tentative.tentative = "rdp"
    observed.evidence = replace(observed.evidence, damaged=(4,), verified=10)
    colored = draw(observed, 118, color=True)
    assert re.search(r"\x1b\[32mProtocol confirmed\x1b\[0m", colored)
    assert re.search(r"\x1b\[33mTentative\x1b\[0m", colored)
    assert re.search(r"\x1b\[31m10/11\x1b\[0m", colored)
    assert re.search(r"\x1b\[2m \| declared by banner #2", colored)
    assert ssh.product_source == "banner #2"


def test_web_section_shows_codes_redirects_sizes_and_sources(overview):
    text = draw(overview, 120, show_all=True)
    assert re.search(r"/admin\s+301\s+GET\s+169\s+http://192.0.2.10/admin/\s+gobuster #11", text)
    assert re.search(r"/\s+200\s+HEAD\s+-\s+-\s+curl #6", text)
    assert "8 paths answered HTTP 200 with 4242 bytes each; grouped as one answer" in text


def test_evidence_section_shows_short_references_and_the_follow_up_commands(overview):
    text = draw(overview, 160)
    assert "11/11 imports verified by SHA-256" in text and "2 audit records" in text
    assert "import-info" in text and "audit check" in text
    assert not re.search(r"\b[0-9a-f]{64}\b", text.split("EVIDENCE AND AUDIT")[1])
    assert "#11 gobuster" in draw(overview, 160, show_all=True).split("EVIDENCE AND AUDIT")[1]


def test_hostile_text_cannot_drive_the_terminal(overview):
    """Whatever a server managed to store is printed as visible text, never as control codes."""
    escape, bell, override, csi = chr(0x1B), chr(7), chr(0x202E), chr(0x9B)
    hostile = f"A{escape}[2J{escape}]0;owned{bell}B{override}C{csi}D"
    evil = overview_copy(overview)
    evil.ports[0].product = hostile
    evil.ports[0].service = hostile
    evil.highlights[0] = replace(evil.highlights[0], title=hostile, why=hostile, source=hostile)
    evil.web[0].server = hostile
    evil.web[0].title = hostile
    evil.web[0].rows[0].path = "/" + hostile
    evil.web[0].rows[0].redirect = hostile
    evil.blocks[0].lines[0] = (hostile, hostile)
    evil.coverage[0] = replace(evil.coverage[0], step=hostile, detail=hostile)
    evil.footnotes.append(hostile)
    forbidden = {escape, bell, override, csi}
    for width in (50, 120):
        text = draw(evil, width)
        assert not forbidden & set(text), width
        assert chr(92) + "x1b" in text  # shown as visible text instead
    # With colour on, the only escape sequences left are Rich's own style codes.
    assert not forbidden & set(ANSI.sub("", draw(evil, 100, color=True)))


def test_tables_become_stacked_lines_on_a_narrow_terminal(overview):
    text = draw(overview, 50)
    assert "PORT " not in text.split("PORTS AND SERVICES")[1].split("WEB ENUMERATION")[0]
    assert re.search(r"22/tcp open\s+SSH", text)


def test_inventory_lists_every_recorded_port(overview):
    out = io.StringIO()
    view.render_inventory(Console(file=out, width=100, force_terminal=False), overview)
    text = out.getvalue()
    assert "25/tcp" in text and "closed" in text and "filtered" in text
    assert "8 closed" in text and "2 filtered" in text and "16 ports scanned" in text


def test_durations_and_dates_are_readable():
    assert view.duration(None) == "-" and view.duration(3.14) == "3.1s"
    assert view.duration(102) == "1m 42s" and view.duration(7260) == "2h 01m"
    assert view.moment("2026-12-06T18:22:00+00:00") == "2026-12-06 18:22 UTC"
    assert view.moment(None) == "-" and view.moment("not a date") == "not a date"


# --- live lines --------------------------------------------------------------------------------


def console_for(width=100):
    out = io.StringIO()
    return Console(file=out, width=width, force_terminal=False, legacy_windows=False), out


def test_step_lines_show_state_detail_and_time():
    console, out = console_for()
    live.step(console, "completed", "curl HEAD http://192.0.2.10/", "HTTP/1.1 200 OK", 0.34)
    live.step(console, "partial", "gobuster", "3 failed requests", 12.0, indent=2)
    live.step(console, "skipped", "dns", "dig is not available")
    lines = out.getvalue().splitlines()
    assert lines[0].startswith("✔ curl HEAD") and "0.3s" in lines[0]
    assert lines[1].startswith("  ◐ gobuster") and "partial" in lines[1]
    assert lines[2].startswith("○ dns") and "skipped" in lines[2]


def test_step_text_from_servers_is_neutralized():
    console, out = console_for()
    live.step(console, "completed", "curl", "HTTP/1.1 200 \x1b[31mOK\x07")
    assert "\x1b" not in out.getvalue() and "\x07" not in out.getvalue()


def test_counter_tools_and_facts():
    console, out = console_for()
    live.counter(console, 2, 5, "web tcp/80")
    assert out.getvalue().strip() == "[2/5] web tcp/80"
    line = live.tools(console, {"nmap": "/usr/bin/nmap", "dig": None})
    assert "nmap ✔" in line.plain and "dig ○ missing" in line.plain
    console, out = console_for()
    live.facts(console, [("Target", "192.0.2.10"), ("Plan", "first\nsecond")])
    shown = out.getvalue().splitlines()
    assert shown[0].startswith("Target") and shown[1].startswith("Plan") and "second" in shown[2]
    assert "\\x0a" not in out.getvalue()


# --- commands ----------------------------------------------------------------------------------


@pytest.fixture
def workspace(tmp_path):
    return data.populate(tmp_path / "work")


def invoke(*args):
    return CliRunner().invoke(app, list(args))


def test_summary_command_shows_the_recorded_overview_without_running_anything(workspace):
    result = invoke("summary", "-w", str(workspace))
    assert result.exit_code == 0, (result.output, result.exception)
    for title in SECTIONS:
        assert title in result.output
    assert "recorded" in result.output.splitlines()[0]
    # The workspace stays read-only apart from the audit record of this command.
    assert "Traceback" not in result.output


def test_summary_all_and_target_options(workspace):
    result = invoke("summary", "--all", "--target", data.TARGET, "-w", str(workspace))
    assert result.exit_code == 0 and "more: zeroscope summary --all" not in result.output
    missing = invoke("summary", "--target", "192.0.2.99", "-w", str(workspace))
    assert missing.exit_code == 1 and "Target not found" in missing.output


def test_inventory_command_lists_all_ports(workspace):
    result = invoke("inventory", "-w", str(workspace))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "3389/tcp" in result.output and "25/tcp" in result.output
    assert "8 closed" in result.output and "16 ports scanned" in result.output


def test_summary_on_a_workspace_without_data_explains_what_to_do(tmp_path):
    empty = init_workspace(tmp_path / "empty")
    result = invoke("summary", "-w", str(empty))
    assert result.exit_code == 1 and "zeroscope scan TARGET" in result.output
    outside = tmp_path / "plain"
    outside.mkdir()
    assert invoke("inventory", "-w", str(outside)).exit_code == 1


def test_a_damaged_import_is_what_turns_the_overview_red(tmp_path):
    root = data.populate(tmp_path / "work")
    with closing(sqlite3.connect(root / DATABASE)) as conn, conn:
        conn.execute("UPDATE imports SET original = X'00' WHERE id = 3")
    text = draw(build(root), 120, color=True)
    codes = sgr(text)
    assert "31" in codes
    assert "integrity failed for imports #3" in ANSI.sub("", text)


# --- a workspace built only from direct checks (no port scan, no recorded run) -------------------


@pytest.fixture(scope="module")
def direct(tmp_path_factory):
    root = init_workspace(tmp_path_factory.mktemp("direct") / "work")
    data.greeting(root, 2121, b"220 fictional greeting ready\r\n")
    data.tls(root, 8443)
    data.web(root, f"http://{data.TARGET}:8080/", data.ROOT_HEAD, headers_only=True)
    return build(root)


def test_without_a_port_scan_the_ports_section_says_which_checks_answered(direct):
    text = draw(direct, 100)
    ports = text.split("PORTS AND SERVICES")[1].split("WEB ENUMERATION")[0]
    assert "No port scan is recorded." in ports
    assert "Direct checks answered on tcp/2121, tcp/8080, tcp/8443." in ports
    assert "No open TCP port is recorded" not in text


def test_a_recorded_scan_with_no_open_port_keeps_the_plain_sentence(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = data.nmap_xml(open_ports=(), filtered=())
    from zeroscope.parsers import nmap

    data.store(root, "nmap", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml))
    ports = draw(build(root), 100).split("PORTS AND SERVICES")[1].split("WEB ENUMERATION")[0]
    assert "No open TCP port is recorded." in ports and "No port scan" not in ports


def test_without_a_recorded_run_the_run_row_says_so_instead_of_dashes(direct):
    panel = draw(direct, 100).split("KEY HIGHLIGHTS")[0]
    assert "no ZeroScope run recorded; data come from imports" in " ".join(panel.split())
    assert "- ·" not in panel


def test_a_recorded_run_keeps_its_date_duration_and_outcome(overview):
    panel = draw(overview, 120, status="partial").split("KEY HIGHLIGHTS")[0]
    assert "2026-12-06 18:22 UTC" in panel and "1m 42s" in panel and "partial" in panel


def test_inventory_without_a_scan_does_not_invent_zero_counts(direct):
    out = io.StringIO()
    view.render_inventory(Console(file=out, width=100, force_terminal=False), direct)
    text = out.getvalue()
    assert "No port scan is recorded." in text
    assert "NOT OPEN" not in text and "0 closed" not in text
