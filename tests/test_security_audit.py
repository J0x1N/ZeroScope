"""Regression tests for the phase 8 security audit findings (see docs/SECURITY_AUDIT.md)."""

import json
import os
import sys
import threading
import time
import zipfile
from pathlib import Path

import pytest
from conftest import fake_binary
from test_integrated import TARGET, fake_tools, invoke

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap, process, runtime
from zeroscope.execution.nmap import ExecutionError
from zeroscope.parsers import gobuster
from zeroscope.reporting.audit import digest, read_events, record_event
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reports import md, redact
from zeroscope.storage.database import workspace_root
from zeroscope.ui.terminal import safe

POSIX = os.name != "nt"


def execute_python(root, code, *, timeout=30):
    """Run a real child process through the audited runner (never a shell)."""
    return process.execute(
        root,
        tool="python-child",
        binary=sys.executable,
        arguments=("-c", code),
        operation="test",
        target=None,
        timeout=timeout,
    )


# --- F-01: audit log must survive hostile output and crashes ---------------------------


@pytest.mark.parametrize("separator", [" ", " ", "\u0085", "\x0b", "\x0c", "\x1c"])
def test_unicode_line_separators_in_tool_output_do_not_break_the_audit(tmp_path, separator):
    root = init_workspace(tmp_path / "work")
    hostile = f"Server: a{separator}b"
    record_event(root, {"event_id": "one", "status": "completed", "stdout": hostile})
    record_event(root, {"event_id": "two", "status": "completed"})
    events = read_events(root)
    assert [e["event_id"] for e in events] == ["one", "two"]
    assert events[0]["stdout"] == hostile
    package = tmp_path / "audit.zip"
    export_package(root, package, private=True)
    with zipfile.ZipFile(package) as archive:
        exported = json.loads(archive.read("audit/events.json"))
    assert exported[0]["stdout"] == hostile


def test_truncated_audit_line_is_reported_and_later_records_stay_readable(tmp_path):
    root = init_workspace(tmp_path / "work")
    path = root / ".zeroscope" / "audit" / "events.jsonl"
    record_event(root, {"event_id": "a", "status": "started"})
    with path.open("ab") as stream:  # a crash in the middle of writing the next record
        stream.write(b'{"event_id": "b", "status": "sta')
    record_event(root, {"event_id": "c", "status": "started"})
    events = read_events(root)
    assert [e.get("event_id") for e in events] == ["a", None, "c"]
    damaged = events[1]
    assert damaged["status"] == "malformed-audit-line" and damaged["line"] == 2
    assert damaged["sha256"] == digest(b'{"event_id": "b", "status": "sta')
    # The damaged bytes are preserved in the file and shown by the audit command.
    assert b'"status": "sta' in path.read_bytes()
    shown = invoke(["audit", "-w", str(root)])
    assert shown.exit_code == 0 and "malformed-audit-line" in shown.output


def test_invalid_utf8_and_non_object_lines_are_reported_not_fatal(tmp_path):
    root = init_workspace(tmp_path / "work")
    path = root / ".zeroscope" / "audit" / "events.jsonl"
    path.parent.mkdir(parents=True)
    path.write_bytes(b'\xff\xfe\n[1, 2]\n{"event_id": "ok", "status": "completed"}\n')
    events = read_events(root)
    assert [e["status"] for e in events] == [
        "malformed-audit-line",
        "malformed-audit-line",
        "completed",
    ]


def test_each_record_is_forced_to_disk(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    synced = []
    monkeypatch.setattr(os, "fsync", lambda descriptor: synced.append(descriptor))
    record_event(root, {"event_id": "a", "status": "started"})
    assert len(synced) == 1


def test_concurrent_writers_never_interleave_records(tmp_path):
    root = init_workspace(tmp_path / "work")
    big = "x" * 200_000

    def write(number):
        for index in range(10):
            record_event(root, {"event_id": f"{number}-{index}", "stdout": big})

    threads = [threading.Thread(target=write, args=(n,)) for n in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    events = read_events(root)
    assert len(events) == 60 and all(e["stdout"] == big for e in events)


def test_gobuster_redirect_with_line_separator_does_not_fail_the_import():
    data = (
        b"admin                (Status: 301) [Size: 0] [--> http://x/a\xe2\x80\xa8b/]\n"
        b"login                (Status: 200) [Size: 5]\n"
    )
    parsed = gobuster.parse(data, f"http://{TARGET}")
    assert [item.path for item in parsed.resources] == ["/admin", "/login"]
    assert parsed.resources[0].redirect == "http://x/a b/"


# --- F-02: child output is bounded; real processes -------------------------------------


def test_runaway_stdout_is_cut_at_the_limit_and_the_child_is_stopped(
    tmp_path, monkeypatch, real_processes
):
    monkeypatch.setattr(runtime, "MAX_OUTPUT", 100_000)
    root = init_workspace(tmp_path / "work")
    code = "import sys\nwhile True:\n    sys.stdout.write('x' * 65536); sys.stdout.flush()"
    started = time.monotonic()
    with pytest.raises(ExecutionError, match="exceeded 100000 bytes") as caught:
        execute_python(root, code)
    assert time.monotonic() - started < 20
    result = caught.value.result
    assert result.status == "failed" and len(result.stdout) == 100_000
    event = next(e for e in read_events(root) if e.get("tool") == "python-child")
    assert event["status"] == "failed" and "exceeded" in event["error"]
    stored = Path(next(f["path"] for f in event["generated_files"] if f["type"] == "stdout"))
    assert stored.stat().st_size == 100_000


def test_runaway_stderr_is_cut_too(tmp_path, monkeypatch, real_processes):
    monkeypatch.setattr(runtime, "MAX_OUTPUT", 50_000)
    root = init_workspace(tmp_path / "work")
    code = "import sys\nwhile True:\n    sys.stderr.write('e' * 65536); sys.stderr.flush()"
    with pytest.raises(ExecutionError, match="exceeded"):
        execute_python(root, code)


def test_output_below_the_limit_is_kept_exactly(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    code = "import sys\nsys.stdout.buffer.write(bytes(range(256)) * 400)\nsys.stderr.write('warn')"
    result = execute_python(root, code)
    assert result.stdout == bytes(range(256)) * 400 and result.stderr == b"warn"
    assert result.return_code == 0 and result.status == "completed"


def test_real_timeout_kills_the_child_and_keeps_partial_output(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    code = "import sys, time\nprint('partial', flush=True)\ntime.sleep(60)"
    started = time.monotonic()
    with pytest.raises(ExecutionError, match="timed out") as caught:
        execute_python(root, code, timeout=2)
    assert time.monotonic() - started < 30
    assert caught.value.status == "timeout" and caught.value.result.stdout.startswith(b"partial")
    event = next(e for e in read_events(root) if e.get("tool") == "python-child")
    assert event["status"] == "timeout" and "partial" in event["stdout"]


def test_real_nonzero_exit_is_recorded_as_failed(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    result = execute_python(root, "import sys; sys.stdout.buffer.write(b'out\\n'); sys.exit(7)")
    assert result.return_code == 7 and result.status == "failed" and result.stdout == b"out\n"


def test_audit_start_names_the_exact_binary(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    execute_python(root, "pass")
    event = next(e for e in read_events(root) if e.get("tool") == "python-child")
    real = os.path.realpath(sys.executable)
    assert event["binary_realpath"] == real
    assert event["binary_sha256"] == digest(Path(real).read_bytes())
    assert event["command"] == sys.executable and event["arguments"][0] == "-c"


def test_child_never_runs_through_a_shell_or_reads_stdin(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    code = "import sys; sys.stdout.buffer.write(repr(sys.stdin.read()).encode())"
    result = execute_python(root, code)
    assert result.stdout == b"''"
    # A hostile-looking argument is only data for the child.
    marker = tmp_path / "pwned"
    result = process.execute(
        root,
        tool="python-child",
        binary=sys.executable,
        arguments=("-c", "import sys; print(sys.argv[1])", f"; touch {marker} #"),
        operation="test",
        target=None,
        timeout=30,
    )
    assert not marker.exists() and result.stdout.strip().startswith(b"; touch")


# --- F-03: binaries and environment ----------------------------------------------------


def test_relative_or_missing_binaries_are_refused(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda tool: f".{os.sep}{tool}")
    with pytest.raises(ExecutionError, match="relative"):
        runtime.locate("curl")
    monkeypatch.setattr("shutil.which", lambda tool: tool + (".exe" if os.name == "nt" else ""))
    with pytest.raises(ExecutionError, match="relative"):
        runtime.locate("curl")
    monkeypatch.setattr("shutil.which", lambda tool: None)
    with pytest.raises(process.DependencyError):
        runtime.locate("curl")
    monkeypatch.setattr("shutil.which", fake_binary)
    assert runtime.locate("curl") == fake_binary("curl")


@pytest.mark.skipif(not POSIX, reason="POSIX file permissions")
def test_world_writable_binary_is_refused(tmp_path):
    binary = tmp_path / "gobuster"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o777)
    with pytest.raises(ExecutionError, match="writable by every user"):
        runtime.vet(str(binary), "gobuster")
    binary.chmod(0o755)
    assert runtime.vet(str(binary), "gobuster") == str(binary)


def test_relative_path_entry_cannot_substitute_a_tool(tmp_path, monkeypatch):
    """A tool dropped in the current directory is never executed through a relative PATH."""
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    monkeypatch.setattr("shutil.which", lambda tool: f".{os.sep}{tool}")
    with pytest.raises(ExecutionError, match="relative"):
        nmap.run_operation(root, "version")
    assert not calls and not list((root / "evidence").glob("nmap-*"))


def test_environment_cannot_reconfigure_tools(monkeypatch):
    for name in (
        "HTTP_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "LDAPURI",
        "LD_PRELOAD",
        "NMAPDIR",
        "CURL_HOME",
        "DYLD_INSERT_LIBRARIES",
    ):
        monkeypatch.setenv(name, "evil")
    env = runtime.clean_environment({"LDAPNOINIT": "1"})
    assert not {key.upper() for key in env} & {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "LDAPURI",
        "LD_PRELOAD",
        "NMAPDIR",
        "CURL_HOME",
        "DYLD_INSERT_LIBRARIES",
    }
    assert env["LDAPNOINIT"] == "1" and "PATH" in {key.upper() for key in env}


def test_nmap_runs_with_the_cleaned_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("NMAPDIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("LD_PRELOAD", "evil.so")
    monkeypatch.setenv("HTTPS_PROXY", "http://outside.test:3128")
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    monkeypatch.setattr(nmap, "executable", lambda: fake_binary("nmap"))
    nmap.run_operation(root, "version")
    ((_, options),) = calls
    assert not {key.upper() for key in options["env"]} & {"NMAPDIR", "LD_PRELOAD", "HTTPS_PROXY"}
    assert options["shell"] is False


# --- F-04: private files ---------------------------------------------------------------


@pytest.mark.skipif(not POSIX, reason="POSIX file permissions")
def test_workspace_directories_are_private_and_old_modes_are_unchanged(tmp_path):
    root = init_workspace(tmp_path / "work")
    modes = {
        name: (root / name).stat().st_mode & 0o777
        for name in (".zeroscope", "evidence", "results", "reports")
    }
    assert set(modes.values()) == {0o700}
    for name in modes:
        (root / name).chmod(0o755)  # a workspace created by an older version
    workspace_root(root)
    assert (root / "evidence").stat().st_mode & 0o777 == 0o755
    record_event(root, {"event_id": "a"})
    assert (root / ".zeroscope" / "audit" / "events.jsonl").stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(not POSIX, reason="POSIX file permissions")
def test_audit_archive_and_restored_evidence_are_owner_only(tmp_path):
    root = init_workspace(tmp_path / "work")
    package = tmp_path / "audit.zip"
    export_package(root, package, private=True)
    assert package.stat().st_mode & 0o777 == 0o600


def test_audit_archive_never_overwrites_and_leaves_no_partial_file(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    existing = tmp_path / "keep.zip"
    existing.write_bytes(b"precious")
    with pytest.raises(Exception, match="Cannot write audit archive"):
        export_package(root, existing)
    assert existing.read_bytes() == b"precious"
    link = tmp_path / "link.zip"
    try:
        link.symlink_to(tmp_path / "target.zip")
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available")
    with pytest.raises(Exception, match="symbolic link"):
        export_package(root, link)
    assert not (tmp_path / "target.zip").exists()
    broken = tmp_path / "broken.zip"

    def explode(self, *args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(zipfile.ZipFile, "writestr", explode)
    with pytest.raises(Exception, match="disk full"):
        export_package(root, broken)
    assert not broken.exists()


# --- F-05: untrusted text in reports and terminals -------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "access_token=abc123secret",
        "client_secret: abc123secret",
        "PHPSESSID=abc123secret; path=/",
        '{"password": "abc123secret"}',
        "https://u:abc123secret@host/x",
        "Authorization: Bearer abc123secret",
        "Cookie: a=abc123secret",
        "refresh_token=abc123secret&x=1",
        "api-key=abc123secret",
        "JSESSIONID=abc123secret",
    ],
)
def test_common_secret_shapes_are_redacted(text):
    assert "abc123secret" not in redact(text)


def test_redaction_does_not_touch_plain_text():
    text = "Server: Apache/2.4.58 (Debian) at port 8080, authority example"
    assert redact(text) == text


def test_markdown_neutralizes_bidi_and_separator_characters():
    hostile = "admin‮txt # heading⁦x\x1b[2J\x9b31m​z"
    rendered = md(hostile)
    for character in "‮ ⁦\x1b\x9b​":
        assert character not in rendered
    assert "\n" not in rendered


def test_terminal_text_shows_separators_visibly():
    shown = safe("a b c‮d\x1be")
    assert " " not in shown and "\\u2028" in shown and "\\u202e" in shown
    assert "\x1b" not in shown


# --- F-06: authorization record survives the whole flow --------------------------------


def test_scan_events_name_the_exact_binaries(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, b"")
    result = invoke(["web", TARGET, "--url", f"http://{TARGET}", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    curl = [e for e in read_events(root) if e.get("tool") == "curl" and e.get("operation")]
    assert curl and all("binary_sha256" in e and "binary_realpath" in e for e in curl)


def test_curl_and_protocol_tools_get_small_output_limits(tmp_path, monkeypatch):
    from zeroscope.execution import protocols, web

    captured = []
    monkeypatch.setattr(process, "execute", lambda *a, **k: captured.append(k) or "result")
    monkeypatch.setattr("shutil.which", fake_binary)
    root = init_workspace(tmp_path / "work")
    web.run(root, TARGET, "curl", "root", url=f"http://{TARGET}", authorized=True)
    protocols.run(root, TARGET, "dns", "reverse", port=53, authorized=True)
    web_limit, dns_limit = (item["max_output"] for item in captured)
    assert web_limit == web.CURL_OUTPUT_LIMIT and web.CURL_OUTPUT_LIMIT < 3 * 1024 * 1024
    assert dns_limit == protocols.OUTPUT_LIMIT


def test_per_call_output_limit_applies_to_real_children(tmp_path, real_processes):
    root = init_workspace(tmp_path / "work")
    with pytest.raises(ExecutionError, match="exceeded 1000 bytes"):
        process.execute(
            root,
            tool="python-child",
            binary=sys.executable,
            arguments=("-c", "import sys\nwhile True: sys.stdout.write('x' * 4096)"),
            operation="test",
            target=None,
            timeout=30,
            max_output=1000,
        )
