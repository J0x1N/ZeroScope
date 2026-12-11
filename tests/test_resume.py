"""--resume after a killed process, with other settings or with another tool version."""

import pytest
from test_exhaustive_scan import (
    BLOCKS,
    OPEN,
    SERVICES,
    answering,  # noqa: F401 - fixture
    invoke,
    lab,
    nmap_runs,
    root,  # noqa: F401 - fixture
    scanner,
    summary_event,
)
from test_integrated import TARGET

from zeroscope.reporting.audit import read_events


class Killed(BaseException):
    """Stands for the process disappearing: nothing may catch it and summarise."""


def killed_on(first_port):
    def block(process, spec):
        if spec.startswith(f"{first_port}-"):
            raise Killed

    return block


def flat(result):
    return " ".join(result.output.split())


def test_blocks_of_a_killed_run_are_not_examined_again(root, monkeypatch, answering):  # noqa: F811
    lab(monkeypatch, scanner(OPEN, SERVICES, block=killed_on(16385)))
    with pytest.raises(Killed):
        invoke("scan", TARGET, "-w", str(root))
    assert not [e for e in read_events(root) if e.get("operation") == "run-summary"]
    first = next(e for e in read_events(root) if e.get("operation") == "scan-checkpoint")
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    result = invoke("scan", TARGET, "--resume", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert nmap_runs(calls) == BLOCKS[2:]
    coverage = summary_event(root)["discovery"]
    assert coverage["examined"] == 65535 and len(coverage["imports"]) == len(BLOCKS)
    path = root / "reports" / f"run-{TARGET}-(1).md"
    assert first["report_attempt"] in path.read_text(encoding="utf-8")


def test_other_settings_and_another_nmap_are_said_aloud(root, monkeypatch, answering):  # noqa: F811
    lab(monkeypatch, scanner(OPEN, SERVICES))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert summary_event(root)["discovery"]["tool_version"] == "Nmap version 7.99"

    plain = invoke("scan", TARGET, "--resume", "-w", str(root))
    assert "other settings" not in flat(plain) and "earlier ports" not in flat(plain)

    changed = invoke("scan", TARGET, "--resume", "--skip", "web", "--load", "low", "-w", str(root))
    assert "other settings than the earlier run (--skip, --load)" in flat(changed)

    def newer(process, arguments):
        if process.tool == "nmap" and "--version" in arguments:
            return b"Nmap version 7.991\n", b""
        return scanner(OPEN, SERVICES)(process, arguments)

    lab(monkeypatch, newer)
    updated = invoke("scan", TARGET, "--resume", "-w", str(root))
    assert "examined with Nmap version 7.99, the rest with Nmap version 7.991" in flat(updated)
    (path,) = (root / "reports").glob("run-*).md")
    assert path.name == f"run-{TARGET}-(1).md"
    summaries = [e for e in read_events(root) if e.get("operation") == "run-summary"]
    text = path.read_text(encoding="utf-8")
    assert len({e["report_group"] for e in summaries}) == 1
    manifest = path.with_suffix(".evidence.md").read_text(encoding="utf-8")
    assert all(e["event_id"] in manifest for e in summaries)
    again = invoke("report", "prepare", "--run", summaries[0]["event_id"], "-w", str(root))
    assert again.exit_code == 0 and str(path) in again.output
    assert path.read_text(encoding="utf-8") == text
