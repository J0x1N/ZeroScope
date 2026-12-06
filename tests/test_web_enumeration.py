"""Web enumeration flow with simulated executors: wordlists, base paths, Gobuster 3.8.2, audit."""

from pathlib import Path

import pytest
from test_integrated import GOBUSTER_382, HEAD, TARGET, fake_tools, invoke, verify_package
from test_wordlist import DIRB_HEAD, DIRB_TAIL, dirb_style

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import web
from zeroscope.execution.nmap import Result
from zeroscope.reporting.audit import digest, read_events
from zeroscope.reporting.package import export_package
from zeroscope.storage.database import list_rows, original_evidence

FORBIDDEN_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nServer: lab\r\n\r\n"
GOBUSTER_GET = b"""Starting gobuster in directory enumeration mode
admin                (Status: 301) [Size: 312] [--> http://192.0.2.10/admin/]
.htaccess            (Status: 403) [Size: 277]
@                    (Status: 200) [Size: 0]
login                (Status: 200) [Size: 1024]
Finished
"""
WILDCARD_STDERR = (
    b"Error: the server returns a status code that matches the provided options for non existing "
    b"urls. http://192.0.2.10/7a3b1c => 200 (Length: 4242). Please exclude the response length "
    b"or the status code or set the wildcard option.\n"
)


def gobuster_runs(calls):
    return [call[0] for call in calls if Path(call[0][0]).stem == "gobuster" and "dir" in call[0]]


def option(arguments, name):
    return arguments[arguments.index(name) + 1]


def events_of(root, tool, operation):
    return [
        e for e in read_events(root) if e.get("tool") == tool and e.get("operation") == operation
    ]


def snapshot(event, kind="wordlist"):
    entry = next(item for item in event["generated_files"] if item["type"] == kind)
    return Path(entry["path"]).read_bytes()


@pytest.fixture
def dirb_file(tmp_path):
    path = tmp_path / "kali" / "dirb" / "common.txt"
    path.parent.mkdir(parents=True)
    # A blank first line puts "@" on line 28, the line that failed on Kali.
    path.write_bytes(b"\n" + dirb_style())
    return path


def web_args(root, wordlist, *extra, url=f"http://{TARGET}"):
    return ["web", TARGET, "--url", url, "--wordlist", str(wordlist), *extra, "-w", str(root)]


# --- The reported failure ----------------------------------------------------------------


def test_kali_dirb_common_with_at_on_line_28_runs_gobuster(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    dirb_file = tmp_path / "common.txt"
    dirb_file.write_bytes(b"\n" + dirb_style())
    result = invoke(web_args(root, dirb_file, "--gobuster-method", "GET", "--threads", "20"))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "unsafe path entry" not in result.output and "Invalid wordlist" not in result.output
    (arguments,) = gobuster_runs(calls)
    assert option(arguments, "--method") == "GET" and option(arguments, "--threads") == "20"
    assert option(arguments, "--url") == f"http://{TARGET}"
    event = events_of(root, "gobuster", "directories")[0]
    words = snapshot(event).decode().split("\n")[:-1]
    assert "@" in words and ".git/HEAD" in words and "cgi-bin/" in words
    assert len(words) == len(DIRB_HEAD[:27]) + len(DIRB_TAIL)
    assert not set(words) & set(arguments), "wordlist content must never reach the command line"


def test_dry_run_with_kali_list_reports_without_executing(tmp_path, monkeypatch):
    dirb = tmp_path / "common.txt"
    dirb.write_bytes(b"\n" + dirb_style())
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    before = sorted(tmp_path.iterdir())
    result = invoke(
        ["web", TARGET, "--url", f"http://{TARGET}", "--wordlist", str(dirb), "--dry-run"]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "Dry run" in result.output and "37 usable entries" in " ".join(result.output.split())
    assert sorted(tmp_path.iterdir()) == before


def test_wordlist_outside_the_workspace_is_read_only_input(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, b"")
    elsewhere = tmp_path / "home" / "kali" / "wordlists"
    elsewhere.mkdir(parents=True)
    path = elsewhere / "custom.txt"
    path.write_bytes(dirb_style())
    stamp = (path.read_bytes(), path.stat().st_mtime_ns)
    assert invoke(web_args(root, path)).exit_code == 0
    assert (path.read_bytes(), path.stat().st_mtime_ns) == stamp
    assert sorted(item.name for item in elsewhere.iterdir()) == ["custom.txt"]


# --- Origin boundary and base paths -----------------------------------------------------


def test_base_path_enumerates_below_it_and_elsewhere_on_the_same_origin(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("admin\n.git\n@\n/login\n/.well-known/security.txt\n/app/inside\n")
    url = f"http://{TARGET}:8080/app/"
    result = invoke(web_args(root, words, url=url))
    assert result.exit_code == 0, (result.output, result.exception)
    runs = gobuster_runs(calls)
    assert [option(arguments, "--url") for arguments in runs] == [
        f"http://{TARGET}:8080/app/",
        f"http://{TARGET}:8080",
    ]
    inside, outside = events_of(root, "gobuster", "directories")
    assert snapshot(inside) == b"admin\n.git\n@\ninside\n"
    assert snapshot(outside) == b"login\n.well-known/security.txt\n"
    for event in (inside, outside):
        assert all(urlpart.startswith(f"http://{TARGET}:8080") for urlpart in [event["url"]])


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.11/",
        "http://192.0.2.10.evil.test/",
        "http://outside.test/",
        "ftp://192.0.2.10/",
        "http://u:p@192.0.2.10/",
        "http://192.0.2.10/../etc/",
        "http://192.0.2.10/?x=1",
    ],
)
def test_host_port_protocol_and_scope_changes_are_refused_before_any_execution(
    tmp_path, monkeypatch, url
):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    result = invoke(web_args(root, words, url=url))
    assert result.exit_code != 0 and not calls
    assert not list((root / "evidence").iterdir())


def test_other_port_and_scheme_of_the_same_ip_are_distinct_authorized_origins(tmp_path):
    for url in (f"http://{TARGET}:8080", f"https://{TARGET}:8443/app/", f"http://{TARGET}"):
        assert web.endpoint(TARGET, url).startswith(url.split("/", 3)[0])
    assert web.origin_of(f"https://{TARGET}:8443/app/") == f"https://{TARGET}:8443"


def test_malformed_and_origin_changing_entries_never_reach_gobuster(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    lines = [
        "admin",
        "http://evil.test/x",
        "//evil.test/x",
        "../../etc/passwd",
        "%2e%2e/%2e%2e/etc",
        "a?x=1",
        "a#b",
        "back\\slash",
        "nul%00byte",
        "@",
        ".svn",
    ]
    words.write_text("\n".join(lines) + "\n")
    result = invoke(web_args(root, words))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "8 entries not requested" in " ".join(result.output.split())
    event = events_of(root, "gobuster", "directories")[0]
    assert snapshot(event) == b"admin\n@\n.svn\n"
    rejected = snapshot(event, "wordlist-rejections").decode()
    for text in ("http://evil.test/x", "../../etc/passwd", "a?x=1", "traversal", "authority"):
        assert text in rejected
    summary = event["wordlist"]
    assert summary["entries"] == 3 and summary["rejected"] == 8
    assert summary["sha256"] == digest(words.read_bytes())
    assert len(gobuster_runs(calls)) == 1


def test_strict_wordlist_refuses_the_whole_run_before_any_execution(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("admin\n../x\n")
    result = invoke(web_args(root, words, "--strict-wordlist"))
    assert result.exit_code != 0 and "line 2" in " ".join(result.output.split())
    assert not calls and not list((root / "evidence").iterdir())


# --- Gobuster 3.8.2 behavior --------------------------------------------------------------


def test_head_sizes_are_unknown_and_get_sizes_are_real_including_zero(tmp_path, monkeypatch):
    words = tmp_path / "words.txt"
    words.write_text("admin\n")

    def run(method, stdout):
        def behaviour(process, arguments):
            if process.tool == "gobuster" and arguments[0] == "dir":
                return stdout, b""

        fake_tools(monkeypatch, b"", behaviour=behaviour)
        root = init_workspace(tmp_path / f"work-{method}")
        args = web_args(root, words, "--gobuster-method", method)
        assert invoke(args).exit_code == 0
        return root

    def found(root):
        return [r[2] for r in list_rows(root, "resources") if r[0].startswith(f"http://{TARGET}/")]

    head_root = run("HEAD", GOBUSTER_382)
    assert found(head_root) == [""] * 4
    get_root = run("GET", GOBUSTER_GET)
    assert found(get_root) == [312, 277, 0, 1024]
    shown = invoke(["resources", "-w", str(head_root)]).output
    assert "unknown" in shown


def test_status_and_length_exclusions_and_options_are_passed_through(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    args = web_args(
        root,
        words,
        "--gobuster-method",
        "GET",
        "--threads",
        "40",
        "--delay",
        "25",
        "--extensions",
        "php,txt,bak",
        "--exclude-status",
        "403,500",
        "--exclude-length",
        "277,0",
        "--gobuster-timeout",
        "900",
    )
    result = invoke(args)
    assert result.exit_code == 0, (result.output, result.exception)
    (arguments,) = gobuster_runs(calls)
    assert option(arguments, "--threads") == "40" and option(arguments, "--delay") == "25ms"
    assert option(arguments, "--extensions") == "php,txt,bak"
    assert option(arguments, "--status-codes-blacklist") == "403,404,500"
    assert option(arguments, "--exclude-length") == "277,0"
    assert "--quiet" not in arguments and "--wildcard" not in arguments


def test_http_403_on_the_main_page_does_not_stop_enumeration(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")

    def behaviour(process, arguments):
        if process.tool == "curl" and "--version" not in arguments:
            return FORBIDDEN_403, b""

    calls = fake_tools(monkeypatch, b"", behaviour=behaviour)
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    result = invoke(web_args(root, words, "--get"))
    assert result.exit_code == 0, (result.output, result.exception)
    assert len(gobuster_runs(calls)) == 1
    assert [row[1] for row in list_rows(root, "resources")][:1] == [403]


def test_wildcard_response_stops_gobuster_with_exact_advice(tmp_path, monkeypatch):
    def behaviour(process, arguments):
        if process.tool == "gobuster" and arguments[0] == "dir":
            process.returncode = 1
            return b"", WILDCARD_STDERR

    fake_tools(monkeypatch, b"", behaviour=behaviour)
    root = init_workspace(tmp_path / "work")
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    result = invoke(web_args(root, words))
    output = " ".join(result.output.split())
    assert result.exit_code == 1
    assert "HTTP 200 (length 4242)" in output and "--exclude-status 200" in output
    assert "--gobuster-method GET with --exclude-length 4242" in output
    # The refusal is not hidden: the original output stays as evidence of the failed run.
    event = events_of(root, "gobuster", "directories")[0]
    assert event["return_code"] == 1 and b"non existing urls" in event["stderr"].encode()


def test_wildcard_advice_for_get_mentions_the_length_option(tmp_path):
    stub = Result(b"", WILDCARD_STDERR, 1, "failed", "event", ())
    assert "--exclude-length 4242 to keep other 200" in web.wildcard_advice(stub, "GET")
    assert "use --gobuster-method GET" in web.wildcard_advice(stub, "HEAD")
    other = Result(b"", b"[ERROR] unrelated failure", 1, "failed", "event", ())
    assert web.wildcard_advice(other, "GET") is None


def test_request_errors_are_reported_and_never_hidden(tmp_path, monkeypatch):
    def behaviour(process, arguments):
        if process.tool == "gobuster" and arguments[0] == "dir":
            return GOBUSTER_382, b"[ERROR] error on word admin: connection refused\n" * 3

    fake_tools(monkeypatch, b"", behaviour=behaviour)
    root = init_workspace(tmp_path / "work")
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    result = invoke(web_args(root, words))
    assert result.exit_code == 1
    assert "3 failed requests" in " ".join(result.output.split())


# --- No repeated confirmations and audit --------------------------------------------------


def test_web_flow_never_prompts_and_records_the_explicit_authorization(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("admin\n@\n")
    # An empty stdin makes any confirmation prompt abort; the flow must not ask.
    result = invoke(web_args(root, words, "--get"), input="")
    assert result.exit_code == 0, (result.output, result.exception)
    for text in ("[y/N]", "[Y/n]", "Proceed", "Authorize?", "cancelled"):
        assert text not in result.output
    authorization = [e for e in read_events(root) if e.get("operation") == "authorization"]
    assert [e["authorization"] for e in authorization] == ["explicit-command"]
    assert any("gobuster" in line for line in authorization[0]["plan"])
    for event in read_events(root):
        if event.get("tool") in ("curl", "gobuster") and event.get("operation") != "version":
            assert event["status"] == "completed" and event["authorization"] == "explicit-command"


def test_audit_keeps_the_wordlist_hash_snapshot_and_exports_cleanly(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_bytes(dirb_style())
    assert invoke(web_args(root, words)).exit_code == 0
    event = events_of(root, "gobuster", "directories")[0]
    assert event["wordlist"]["sha256"] == digest(words.read_bytes())
    assert event["wordlist"]["path"] == str(words)
    assert event["entries"] == event["wordlist"]["entries"]
    entry = next(item for item in event["generated_files"] if item["type"] == "wordlist")
    assert digest(Path(entry["path"]).read_bytes()) == entry["sha256"]
    assert original_evidence(root, 2) == GOBUSTER_382
    for private in (True, False):
        package = tmp_path / f"audit-{private}.zip"
        export_package(root, package, private=private)
        assert verify_package(package)


def test_default_limits_allow_large_lists_and_a_lower_limit_stops_before_running(
    tmp_path, monkeypatch
):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "big.txt"
    words.write_bytes(b"".join(b"entry-%d\n" % number for number in range(120_000)))
    refused = invoke(web_args(root, words, "--max-requests", "100000"))
    assert refused.exit_code != 0 and "max-requests" in " ".join(refused.output.split())
    assert not calls
    accepted = invoke([*web_args(root, words), "--dry-run"])
    assert accepted.exit_code == 0 and "120000 entries" in " ".join(accepted.output.split())


def test_curl_headers_for_the_documented_origin_are_unchanged(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, b"")
    result = invoke(["web", TARGET, "--url", f"http://{TARGET}", "--get", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert original_evidence(root, 1) == HEAD


def test_wordlist_with_nothing_for_the_base_path_runs_no_gobuster(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    words = tmp_path / "words.txt"
    words.write_text("/app/\n")
    result = invoke(web_args(root, words, url=f"http://{TARGET}/app/"))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "No wordlist entry applies" in " ".join(result.output.split())
    assert not gobuster_runs(calls)
