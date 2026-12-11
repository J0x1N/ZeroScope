"""Prepare reports locally from synthetic historical runs and imports."""

import os
import re
import uuid
from concurrent.futures import ThreadPoolExecutor

import overview_data as synthetic
import pytest
import typer
from typer.testing import CliRunner

from zeroscope.cli import enumeration, report_output
from zeroscope.cli.main import app
from zeroscope.cli.session import Record, Session
from zeroscope.core.observations import ImportDataError, Observations
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting import reports
from zeroscope.reporting.audit import digest, read_events, record_event
from zeroscope.reporting.reports import report, write_managed
from zeroscope.reporting.runs import select_run
from zeroscope.storage.database import DATABASE, original_evidence
from zeroscope.storage.views import read_view


def save_run(root, *, outcome="completed", discovery=None, steps=(), target=synthetic.TARGET):
    identifier = uuid.uuid4().hex
    record_event(
        root,
        {
            "event_id": identifier,
            "operation": "run-summary",
            "target": target,
            "outcome": outcome,
            "discovery": discovery,
            "profile": "tcp-full",
            "steps": list(steps),
            "not_applicable": ["ldap"],
        },
    )
    return identifier


def prepare(root, *options):
    return CliRunner().invoke(app, ["report", "prepare", "-w", str(root), "-l", "en", *options])


def test_scope_uses_only_recorded_links_and_never_uses_workspace_history(tmp_path):
    root = synthetic.populate(tmp_path / "work", runs=False)
    older = save_run(root, discovery={"imports": [1], "examined": 16, "requested": 16})
    current = save_run(
        root,
        outcome="partial",
        discovery={
            "imports": [1],
            "examined": 16,
            "requested": 16,
            "service_detection": {"imports": [2]},
        },
        steps=[
            {"step": "curl", "status": "completed", "detail": "identical to import #7"},
            {"step": "web paths", "status": "partial", "detail": "import #11; 3 failed requests"},
            {"step": "greeting", "status": "failed", "detail": "error refers to import #3"},
            {"step": "other", "status": "completed", "detail": "import #1000"},
        ],
    )
    vault = tmp_path / "vault"
    vault.mkdir()
    before = (root / DATABASE).read_bytes()
    result = prepare(root, "--run", "latest", "--vault", str(vault))
    assert result.exit_code == 0, (result.output, result.exception)
    path = root / "reports" / f"run-{synthetic.TARGET}-(2).md"
    text = path.read_text(encoding="utf-8")
    manifest = path.with_suffix(".evidence.md")
    evidence = manifest.read_text(encoding="utf-8")
    assert current not in text.split("# Recorded run report", 1)[1]
    assert older not in evidence and current in evidence
    assert "3 failed requests" in text and not re.search(r"\b[0-9a-f]{64}\b", text)
    assert "Not applicable" in text and "References without a verifiable import" in text
    assert re.findall(r'id="evidence-(\d+)"', evidence) == ["1", "2", "7", "11"]
    refs = re.findall(r"\[#(\d+)\]\(" + re.escape(manifest.name) + r"#evidence-(\d+)\)", text)
    assert refs and all(label == identifier for label, identifier in refs)
    assert "nginx" not in text and "OpenSSH" in text and "## Web enumeration" in text
    assert read_events(root)[-1]["generated_files"][0] == {
        "path": str(path),
        "sha256": digest(path.read_bytes()),
    }
    assert (root / DATABASE).read_bytes() == before
    (note,) = vault.rglob(path.name)
    assert str(path) in result.output and str(note) in result.output
    assert "> [!info]" in note.read_text(encoding="utf-8")
    assert note.with_suffix(".evidence.md").read_bytes() == manifest.read_bytes()
    assert not list(vault.rglob("Overview.md"))
    assert prepare(root, "--run", older).exit_code == 0
    prior = root / "reports" / f"run-{synthetic.TARGET}-(1).md"
    prior_manifest = prior.with_suffix(".evidence.md").read_text(encoding="utf-8")
    assert re.findall(r'id="evidence-(\d+)"', prior_manifest) == ["1"]


def test_interrupted_run_without_imports_still_has_report(tmp_path):
    root = init_workspace(tmp_path / "work")
    identifier = save_run(
        root,
        outcome="interrupted",
        steps=[{"step": "Inventory", "status": "not run", "detail": "interrupted"}],
    )
    result = prepare(root, "--run", identifier)
    assert result.exit_code == 0, (result.output, result.exception)
    text = (root / "reports" / f"run-{synthetic.TARGET}-(1).md").read_text(encoding="utf-8")
    assert "interrupted" in text.lower() and "no available linked imports" in text
    assert "interrupted" in result.output


def test_incomplete_or_invalid_run_selection_does_not_infer_membership(tmp_path):
    root = init_workspace(tmp_path / "work")
    missing = prepare(root, "--run", "latest")
    assert missing.exit_code == 1 and "No matching run summary" in missing.output
    identifier = save_run(root, discovery={"imports": [{}]})
    malformed = prepare(root, "--run", identifier)
    assert malformed.exit_code == 1 and "Invalid discovery" in malformed.output
    assert not list((root / "reports").glob("*.md"))


def test_manifest_includes_all_and_only_summaries_in_selected_run_group(tmp_path):
    root = init_workspace(tmp_path / "work")
    group = uuid.uuid4().hex
    identifiers = [uuid.uuid4().hex for _ in range(4)]
    for identifier, target, report_group in (
        (identifiers[0], synthetic.TARGET, group),
        (identifiers[1], synthetic.TARGET, group),
        (identifiers[2], synthetic.TARGET, uuid.uuid4().hex),
        (identifiers[3], "192.0.2.99", group),
    ):
        record_event(
            root,
            {
                "event_id": identifier,
                "operation": "run-summary",
                "target": target,
                "report_group": report_group,
            },
        )
    assert prepare(root, "--run", identifiers[0]).exit_code == 0
    manifest = (root / "reports" / f"run-{synthetic.TARGET}-(1).evidence.md").read_text(
        encoding="utf-8"
    )
    assert all(identifier in manifest for identifier in identifiers[:2])
    assert all(identifier not in manifest for identifier in identifiers[2:])


def test_historical_reports_preserve_personal_files_and_previous_hashes(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    personal = root / "reports" / "report.md"
    personal.write_text("Personal note", encoding="utf-8")
    if os.name == "posix":
        personal.chmod(0o600)
    assert prepare(root).exit_code == 0
    report = personal.with_stem("report-2")
    original = report.read_bytes()
    assert prepare(root).exit_code == 0
    assert sorted(root.joinpath("reports").glob("*.md")) == [report, personal]
    assert personal.read_text(encoding="utf-8") == "Personal note"
    assert report.read_bytes() == original
    assert prepare(root, "-l", "es").exit_code == 0
    assert personal.with_stem("report-3").exists() and report.read_bytes() == original


def test_vault_failure_keeps_the_local_snapshot(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    result = prepare(root, "--vault", str(tmp_path / "missing"))
    assert result.exit_code == 1 and "Obsidian export failed" in result.output
    path = root / "reports" / "report.md"
    assert path.is_file() and read_events(root)[-1]["generated_files"][0]["path"] == str(path)


def test_failed_atomic_publication_keeps_the_existing_managed_note(tmp_path, monkeypatch):
    note = tmp_path / "note.md"
    write_managed(note, "original")
    before = note.read_bytes()

    def fail(_source, _destination):
        raise OSError("simulated publication failure")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(ImportDataError, match="simulated publication failure"):
        write_managed(note, "updated")
    assert note.read_bytes() == before and list(tmp_path.iterdir()) == [note]


def test_managed_update_compares_matching_stat_sources(tmp_path, monkeypatch):
    note = tmp_path / "note.md"
    write_managed(note, "original")
    note.write_text("personal\n" + note.read_text(), encoding="utf-8")
    fstat = os.fstat

    class DescriptorStat:
        def __init__(self, value):
            self.value = value
            self.st_ino = value.st_ino + 1

        def __getattr__(self, name):
            return getattr(self.value, name)

    monkeypatch.setattr(os, "fstat", lambda fd: DescriptorStat(fstat(fd)))
    write_managed(note, "updated")
    assert "personal\n" in note.read_text(encoding="utf-8")
    assert "updated" in note.read_text(encoding="utf-8")


def test_managed_update_rejects_concurrent_edit(tmp_path, monkeypatch):
    note = tmp_path / "note.md"
    write_managed(note, "original")
    open_private = reports.open_private

    def edit_during_staging(path):
        note.write_text(note.read_text(encoding="utf-8") + "personal edit\n", encoding="utf-8")
        return open_private(path)

    monkeypatch.setattr(reports, "open_private", edit_during_staging)
    with pytest.raises(ImportDataError, match="note changed"):
        write_managed(note, "updated")
    assert "personal edit" in note.read_text(encoding="utf-8")
    assert "updated" not in note.read_text(encoding="utf-8")
    assert list(tmp_path.iterdir()) == [note]


def test_automatic_reports_preserve_history_and_reuse_manual_export(tmp_path, monkeypatch, capsys):
    root = synthetic.populate(tmp_path / "work", runs=False)
    vault = tmp_path / "vault"
    vault.mkdir()
    monkeypatch.setenv("ZEROSCOPE_OBSIDIAN_VAULT", str(vault))
    previous = save_run(root)
    older = root / "reports" / f"run-{previous}.md"
    write_managed(older, "Earlier report")
    original = older.read_bytes()

    session = Session(root, synthetic.TARGET)
    session.records.append(Record("Greeting", "completed", "import #2"))
    enumeration._finish(session, outcome="completed", overview=True)
    latest = read_events(root)[-1]["event_id"]
    path = root / "reports" / f"run-{synthetic.TARGET}-(2).md"
    (note,) = vault.rglob(path.name)
    output = capsys.readouterr()
    assert str(path) in output.out and str(note) in output.out
    assert older.read_bytes() == original
    manifest = path.with_suffix(".evidence.md")
    assert re.findall(r'id="evidence-(\d+)"', manifest.read_text(encoding="utf-8")) == ["2"]
    assert "> [!info]" in note.read_text(encoding="utf-8")
    result = CliRunner().invoke(app, ["report", "prepare", "--run", latest, "-w", str(root)])
    assert result.exit_code == 0 and str(path) in result.output
    assert sorted(root.joinpath("reports").glob("*.md")) == sorted([older, path, manifest])


def test_automatic_vault_failure_keeps_markdown_and_reports_error(tmp_path, monkeypatch, capsys):
    root = synthetic.populate(tmp_path / "work", runs=False)
    monkeypatch.setenv("ZEROSCOPE_OBSIDIAN_VAULT", str(tmp_path / "missing"))
    enumeration._finish(Session(root, synthetic.TARGET), outcome="completed", overview=True)
    latest = read_events(root)[-1]
    path = root / "reports" / f"run-{synthetic.TARGET}-(1).md"
    output = capsys.readouterr()
    assert latest["outcome"] == "completed" and path.is_file()
    assert str(path) in output.out and "Obsidian export failed" in output.err


def test_automatic_report_failure_preserves_interruption_and_evidence(
    tmp_path, monkeypatch, capsys
):
    root = synthetic.populate(tmp_path / "work", runs=False)
    original = original_evidence(root, 2)

    def interrupt():
        raise KeyboardInterrupt

    def fail(_path, _text, **_kwargs):
        raise OSError("simulated report write failure")

    monkeypatch.setattr(report_output, "write_managed", fail)
    session = Session(root, synthetic.TARGET)
    session.records.append(Record("Greeting", "completed", "import #2"))
    with pytest.raises(typer.Exit) as exc:
        enumeration._execute(session, interrupt, overview=True)
    assert exc.value.exit_code == 130
    assert read_events(root)[-1]["outcome"] == "interrupted"
    assert original_evidence(root, 2) == original
    assert (
        "Automatic report export failed: simulated report write failure" in capsys.readouterr().err
    )


def test_numbering_and_publication_are_independent_per_ip_and_handle_concurrency(tmp_path):
    root = init_workspace(tmp_path / "work")

    def publish(target):
        run = select_run(root, save_run(root, target=target))
        report_output.publish_report(root, recorded=run)
        return run

    with ThreadPoolExecutor(max_workers=3) as pool:
        runs = list(pool.map(publish, [synthetic.TARGET, "2001:0db8::1", synthetic.TARGET]))
    assert {run.filename for run in runs} == {
        f"run-{synthetic.TARGET}-(1).md",
        f"run-{synthetic.TARGET}-(2).md",
        "run-2001-db8--1-(1).md",
    }
    for run in runs:
        assert run.identifier in (root / "reports" / run.filename).read_text(encoding="utf-8")
    (first,) = [run for run in runs if run.target == synthetic.TARGET and run.number == 1]
    same = prepare(root, "--run", first.identifier, "-l", "es")
    assert same.exit_code == 0 and len(list((root / "reports").glob("*.md"))) == 6


def test_conflicting_managed_report_is_preserved(tmp_path):
    root = init_workspace(tmp_path / "work")
    run = select_run(root, save_run(root))
    path = root / "reports" / run.filename
    write_managed(path, "Report for a different run", run_group=uuid.uuid4().hex)
    before = path.read_bytes()
    result = prepare(root, "--run", run.identifier)
    assert result.exit_code == 1 and "belongs to a different document" in result.output
    assert path.read_bytes() == before


def test_methodology_and_path_states_use_recorded_evidence(tmp_path):
    root = synthetic.populate(tmp_path / "work", runs=False)
    origin = f"http://{synthetic.TARGET}:80"
    evidence = synthetic.web(
        root,
        origin + "/",
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
        b'<a href="/search.php">search</a><script src="/local.js"></script>',
    )
    identifier = save_run(
        root,
        discovery={
            "imports": [1],
            "examined": 16,
            "requested": 16,
            "examined_ports": "1-16",
            "tool_version": "Nmap 7.99",
        },
        steps=[
            {"step": "curl", "status": "completed", "detail": f"import #{evidence}"},
            {"step": "gobuster", "status": "partial", "detail": "3 failed requests"},
        ],
    )
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "report_attempt": identifier,
            "target": synthetic.TARGET,
            "tool": "gobuster",
            "operation": "directories",
            "url": origin,
            "status": "completed",
            "return_code": 0,
            "version": "Gobuster 3.8.2",
            "wordlist": {"path": "/synthetic/common.txt", "sha256": "a" * 64},
            "entries": 4613,
            "arguments": [
                "dir",
                "--method",
                "HEAD",
                "--threads",
                "5",
                "--delay",
                "10ms",
                "--timeout",
                "10s",
            ],
        },
    )
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "report_attempt": identifier,
            "target": synthetic.TARGET,
            "tool": "curl",
            "operation": "resource",
            "url": origin + "/unanswered?token=hidden",
            "status": "timeout",
            "arguments": ["--head", "--", origin + "/unanswered?token=hidden"],
        },
    )
    vault = tmp_path / "vault"
    vault.mkdir()
    result = prepare(root, "--run", identifier, "--vault", str(vault))
    assert result.exit_code == 0, (result.output, result.exception)
    path = root / "reports" / f"run-{synthetic.TARGET}-(1).md"
    text = path.read_text(encoding="utf-8")
    assert "Recorded methodology" in text and "Nmap 7" in text and "Gobuster 3" in text
    assert "4613" in text and "| Extensions | None specified" in text
    assert "| Requests sent | Not recorded |" in text and "3 failed requests" in text
    assert "Recorded query with no usable response stored" in text and "/unanswered" in text
    assert "literal entries" in text and "Referenced, not requested" in text
    assert r"/search\.php" in text and r"/local\.js" in text and "Left alone on purpose" in text
    assert "hidden" not in text and "> [!info] Recorded configuration" in text
    (note,) = vault.rglob(path.name)
    assert note.read_bytes() == path.read_bytes()
    plain = report(root, language="en", recorded_run=select_run(root, identifier))
    assert "[!info]" not in plain and "Recorded methodology" in plain


def test_legacy_recovers_only_imports_with_correlated_audit_evidence(tmp_path):
    root = synthetic.populate(tmp_path / "work", runs=False)
    original = next(row for row in read_view(root).imports if row["id"] == 7)
    invocation = uuid.uuid4().hex
    run = uuid.uuid4().hex
    standalone = uuid.uuid4().hex
    record_event(
        root,
        {
            "event_id": invocation,
            "tool": "ZeroScope",
            "command": "zeroscope",
            "arguments": ["--color", "never", "scan", synthetic.TARGET],
            "started_at": "2026-12-11T12:00:00+00:00",
        },
    )
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "tool": "probe",
            "operation": "greeting",
            "target": synthetic.TARGET,
            "started_at": "2026-12-11T12:00:03+00:00",
            "import_id": 2,
        },
    )
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "tool": "curl",
            "operation": "metadata",
            "target": synthetic.TARGET,
            "started_at": "2026-12-11T12:00:04+00:00",
            "arguments": ["--request", "GET"],
            "url": f"http://{synthetic.TARGET}:80/",
            "generated_files": [
                {"type": "stdout", "path": original["source_path"], "sha256": original["sha256"]},
                {"type": "stdout", "path": original["source_path"], "sha256": "f" * 64},
            ],
        },
    )
    record_event(
        root,
        {
            "event_id": standalone,
            "tool": "ZeroScope",
            "arguments": ["tls", synthetic.TARGET],
            "started_at": "2026-12-11T12:00:06+00:00",
            "duration_seconds": 2,
        },
    )
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "tool": "openssl",
            "operation": "tls",
            "target": synthetic.TARGET,
            "started_at": "2026-12-11T12:00:07+00:00",
            "import_id": 4,
        },
    )
    record_event(
        root,
        {
            "event_id": run,
            "operation": "run-summary",
            "target": synthetic.TARGET,
            "started_at": "2026-12-11T12:00:01+00:00",
            "duration_seconds": 9,
            "discovery": {"imports": [1]},
        },
    )
    record_event(root, {"event_id": invocation, "duration_seconds": 12, "status": "completed"})

    selected = select_run(root, run)
    assert selected.references == {1, 2, 7}
    assert 4 in selected.unattributed and 3 in selected.unattributed
    result = prepare(root, "--run", run)
    assert result.exit_code == 0, (result.output, result.exception)
    path = root / "reports" / selected.filename
    main = path.read_text(encoding="utf-8")
    assert "3/3 imports verified" in main and "without reliable attribution" in main
    assert "GET HTTP 200" in main
    assert "Unattributed imports" in path.with_suffix(".evidence.md").read_text(encoding="utf-8")


def test_explicit_run_import_without_normalized_rows_remains_in_scope(tmp_path):
    root = synthetic.populate(tmp_path / "work", runs=False)
    identifier = synthetic.store(root, "curl", b"discarded record", "synthetic", Observations())
    event = uuid.uuid4().hex
    record_event(
        root,
        {
            "event_id": event,
            "operation": "run-summary",
            "target": synthetic.TARGET,
            "report_imports": [identifier],
        },
    )
    selected = select_run(root, event)
    assert [row["id"] for row in selected.view(root).imports] == [identifier]


@pytest.mark.parametrize(
    ("arguments", "status", "expected"),
    [
        (["dir", "--extensions", "php,txt"], "completed", "php,txt"),
        (["dir", "-x=php"], "partial", r"php \(configured; coverage unconfirmed\)"),
        (["dir", "--extensions"], "failed", "Not recorded"),
        (["dir", "--extensions=php", "-x=txt"], "completed", "Not recorded"),
        (["dir", "--threads", "2"], "completed", "None specified"),
        (["dir", "--", "--extensions"], "completed", "None specified"),
    ],
)
def test_recorded_gobuster_extensions_reflect_effective_arguments(
    tmp_path, arguments, status, expected
):
    root = init_workspace(tmp_path / "work")
    identifier = save_run(root)
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "report_attempt": identifier,
            "target": synthetic.TARGET,
            "tool": "gobuster",
            "operation": "directories",
            "arguments": arguments,
            "status": status,
            "return_code": 0 if status == "completed" else None,
            "url": f"http://{synthetic.TARGET}/",
        },
    )
    content = report(root, language="en", recorded_run=select_run(root, identifier))
    assert f"| Extensions | {expected}" in content
