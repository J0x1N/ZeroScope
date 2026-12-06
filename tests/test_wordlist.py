"""Wordlist validation: URL-entry rules, compatibility with Kali lists and the origin boundary."""

import os
from urllib.parse import urlsplit

import pytest

from zeroscope.execution import web, wordlist
from zeroscope.execution.nmap import ExecutionError

ORIGIN = "http://192.0.2.10:8080"
BS = chr(92)

# The first lines of Kali's /usr/share/wordlists/dirb/common.txt. "@" is a valid URL path
# character and sits on line 28; an older validator refused it as an "unsafe path entry".
DIRB_HEAD = [
    ".bash_history",
    ".bashrc",
    ".cache",
    ".config",
    ".cvs",
    ".cvsignore",
    ".forward",
    ".git/HEAD",
    ".history",
    ".hta",
    ".htaccess",
    ".htpasswd",
    ".listing",
    ".listings",
    ".mysql_history",
    ".passwd",
    ".perf",
    ".profile",
    ".rhosts",
    ".sh_history",
    ".ssh",
    ".subversion",
    ".svn",
    ".svn/entries",
    ".swf",
    ".web",
    "@",
]
DIRB_TAIL = ["_", "_adm", "_admin", "~admin", "~root", "cgi-bin/", "index.php", "$", "a", "0"]

# Characters and shapes that appear in SecLists' Discovery/Web-Content lists.
SECLISTS_STYLE = [
    "*checkout*",
    "*docroot*",
    ".DS_Store",
    ".well-known/security.txt",
    ".well-known/openid-configuration",
    "wp-content/uploads/",
    "index.php~",
    "backup.tar.gz",
    "admin.bak",
    "web.config",
    "a b",
    "café",
    "%",
    "100%",
    "a;b",
    "a=b",
    "!",
    "'",
    "(x)",
    "[x]",
    "{x}",
    "@",
    "@admin",
    "a@b",
    "user:pw@host/x",
    "http:x",
    "javascript:alert",
    "..foo",
    "foo..",
    "a..b",
    "a...b",
    ".git",
    ".svn/entries",
    ".hidden/.config",
    "~",
]


def dirb_style(newline="\n"):
    lines = [*DIRB_HEAD[:27], *DIRB_TAIL]
    assert lines[26] == "@"
    return (newline.join(lines) + newline).encode()


def write(tmp_path, data, name="words.txt"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def entries(prepared):
    return prepared.relative.decode().split("\n")[:-1]


# --- Kali wordlists ----------------------------------------------------------------------


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_dirb_common_style_list_with_at_on_line_28_is_accepted(tmp_path, newline):
    # One blank first line makes "@" line 28, exactly as in the reported failure.
    data = newline.encode() + dirb_style(newline)
    assert data.decode().split(newline)[27] == "@"
    prepared = wordlist.prepare(write(tmp_path, data))
    assert prepared.rejected_total == 0
    assert "@" in entries(prepared) and ".git/HEAD" in entries(prepared)
    assert prepared.entries == len(DIRB_HEAD) + len(DIRB_TAIL)
    # The legacy strict API (used to reproduce the old failure) accepts it too.
    assert b"@\n" in web.read_wordlist(tmp_path / "words.txt")


def test_dirb_list_is_requested_unchanged_by_the_origin_check(tmp_path):
    prepared = wordlist.prepare(write(tmp_path, dirb_style()))
    for group in prepared.groups(ORIGIN):
        for word in group.words.decode().split("\n")[:-1]:
            url = wordlist.request_url(ORIGIN, "/" + word)
            parts = urlsplit(url)
            assert (parts.scheme, parts.hostname, parts.port) == ("http", "192.0.2.10", 8080)
            assert parts.username is None and not parts.query and not parts.fragment


def test_seclists_style_entries_are_all_accepted(tmp_path):
    data = ("# SecLists style\n" + "\n".join(SECLISTS_STYLE) + "\n").encode()
    prepared = wordlist.prepare(write(tmp_path, data))
    assert prepared.rejected_total == 0, prepared.rejected
    assert prepared.comments == 1 and prepared.entries == len(set(SECLISTS_STYLE))
    for entry in entries(prepared):
        parts = urlsplit(wordlist.request_url(ORIGIN, "/" + entry))
        assert parts.hostname == "192.0.2.10" and parts.port == 8080 and parts.username is None


@pytest.mark.parametrize(
    "entry",
    [
        "@",
        "_",
        "-",
        ".svn",
        ".git",
        ".git/HEAD",
        ".well-known",
        ".well-known/acme-challenge/",
        ".htaccess",
        "index.php",
        "backup.tar.gz",
        "a/b/c/d/e.txt",
        "dir/",
        "..foo",
        "foo..",
        "a..b",
        "~user",
        "$",
        "+",
        "*",
        "!",
    ],
)
def test_legitimate_entries_are_not_blocked(entry):
    absolute, decoded = wordlist.normalize(entry)
    wordlist.check_entry(decoded)
    assert not absolute and decoded == entry
    assert wordlist.request_url(ORIGIN, "/" + decoded).startswith(ORIGIN + "/")


def test_names_with_dots_are_not_confused_with_dot_segments():
    for entry in (".svn", ".git", ".well-known", "..foo", "foo..", "a..b", "a...b", ".a.", "..a.."):
        wordlist.check_entry(wordlist.normalize(entry)[1])
    for entry in (".", "..", "../x", "x/..", "a/../b", "./x", "a/./b", "...", "....//"):
        with pytest.raises(wordlist.Reject) as caught:
            wordlist.normalize(entry)
        assert caught.value.category == "traversal"


# --- Origin boundary ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "category"),
    [
        ("http://evil.test/", "authority"),
        ("https://192.0.2.10/", "authority"),
        ("HTTP://192.0.2.10:8080/", "authority"),
        ("ftp://192.0.2.10/x", "authority"),
        ("file:///etc/passwd", "authority"),
        ("//evil.test/x", "authority"),
        ("//192.0.2.10:9090/x", "authority"),
        ("/http://evil.test/x", "authority"),
        ("a\\b", "backslash"),
        ("\\\\evil.test\\share", "backslash"),
        ("a?x=1", "query"),
        ("a#frag", "query"),
        ("?", "query"),
        ("a\x00b", "control"),
        ("a\rb", "control"),
        ("a\tb", "control"),
        ("a\x1bb", "control"),
        ("a%00b", "control"),
        ("a%0ab", "control"),
        ("a%0d%0ab", "control"),
        ("%ff", "encoding"),
        ("%c0%ae%c0%ae/x", "encoding"),
        ("a%2fb", "separator"),
        ("a%5cb", "backslash"),
        ("a" * (wordlist.MAX_ENTRY_CHARS + 1), "length"),
    ],
)
def test_entries_that_change_origin_or_are_ambiguous_are_rejected(entry, category):
    with pytest.raises(wordlist.Reject) as caught:
        wordlist.normalize(entry)
    assert caught.value.category == category


@pytest.mark.parametrize(
    "entry",
    [
        "@evil.test",
        "@evil.test/x",
        "a@evil.test",
        "evil.test:80/x",
        "user:pw@evil.test/",
        "192.0.2.11",
    ],
)
def test_authority_lookalikes_stay_inside_the_authorized_origin(entry):
    """Without a leading slash or scheme these are plain path text; the URL proves it."""
    _, decoded = wordlist.normalize(entry)
    url = wordlist.request_url(ORIGIN, "/" + decoded)
    parts = urlsplit(url)
    assert (parts.scheme, parts.hostname, parts.port) == ("http", "192.0.2.10", 8080)
    assert parts.username is None and parts.password is None


def test_request_url_encodes_special_characters_as_path_text_on_the_same_origin():
    for path in ("//evil.test/x", "/x?y=1", "/x#y", "/..%2f", "/a" + BS + "b", "/@host", "/a;b"):
        parts = urlsplit(wordlist.request_url(ORIGIN, path))
        assert (parts.scheme, parts.hostname, parts.port) == ("http", "192.0.2.10", 8080)
        assert not parts.query and not parts.fragment and parts.username is None
    with pytest.raises(ExecutionError):
        wordlist.request_url(ORIGIN, "relative")


def test_origin_proof_fails_closed_if_url_construction_ever_leaked(monkeypatch):
    """Independent of the encoding step, the resulting URL itself must still be on the origin."""
    monkeypatch.setattr(wordlist, "quote", lambda text, safe="": text)
    for path in ("/x?y=1", "/x#y", "/a@b"):
        if path == "/a@b":
            # "@" in a path is harmless: the host is still the authorized one.
            assert urlsplit(wordlist.request_url(ORIGIN, path)).hostname == "192.0.2.10"
            continue
        with pytest.raises(ExecutionError, match="authorized origin"):
            wordlist.request_url(ORIGIN, path)


@pytest.mark.parametrize(
    "entry",
    [
        "..",
        "../",
        "../etc/passwd",
        "a/../b",
        "a/..",
        "/../x",
        ".%2e/x",
        "%2e%2e/x",
        "%2E%2E%2Fx",
        "..%2fx",
        "%2e%2e%5cx",
        "%252e%252e/x",
        "%25252e%25252e/x",
        "..;/x",
        "a/..;/b",
        ".;/x",
        "．．/x",
        "..／x",
        "....//x",
        "./x",
        "...",
    ],
)
def test_path_traversal_variants_are_never_requested(entry):
    with pytest.raises(wordlist.Reject):
        wordlist.check_entry(wordlist.normalize(entry)[1])


def test_unusable_entries_are_reported_and_do_not_stop_the_rest(tmp_path):
    lines = ["admin", "../etc/passwd", "http://evil.test/", "@", "a?b", ".git", "a\\b", "ok/x"]
    prepared = wordlist.prepare(write(tmp_path, ("\n".join(lines) + "\n").encode()))
    assert entries(prepared) == ["admin", "@", ".git", "ok/x"]
    assert prepared.rejected_total == 4
    assert prepared.rejected_by_category == {
        "traversal": 1,
        "authority": 1,
        "query": 1,
        "backslash": 1,
    }
    assert [(item.line, item.category) for item in prepared.rejected][:2] == [
        (2, "traversal"),
        (3, "authority"),
    ]
    report = prepared.report().decode()
    assert "2\ttraversal\t../etc/passwd" in report and "http://evil.test/" in report
    assert "Wordlist: 4 entries not requested" in "\n".join(prepared.describe())
    with pytest.raises(ExecutionError, match="line 2"):
        wordlist.prepare(write(tmp_path, ("\n".join(lines) + "\n").encode()), strict=True)


def test_a_list_without_usable_entries_is_an_error(tmp_path):
    with pytest.raises(ExecutionError):
        wordlist.prepare(write(tmp_path, b"../a\nhttp://x/\n"))
    with pytest.raises(ExecutionError):
        wordlist.prepare(write(tmp_path, b"\n# only comments\n\n"))


# --- Format handling ----------------------------------------------------------------------


def test_line_endings_blanks_duplicates_bom_and_comments(tmp_path):
    data = b"\xef\xbb\xbfadmin\r\n\r\nlogin\n  spaced  \n# note\nadmin\n\nlogin\r\n#!x\nlast"
    prepared = wordlist.prepare(write(tmp_path, data))
    assert entries(prepared) == ["admin", "login", "spaced", "last"]
    assert prepared.duplicates == 2 and prepared.blank == 2 and prepared.comments == 2
    assert prepared.lines == 10


def test_spaces_unicode_percent_encoding_and_slashes(tmp_path):
    data = "Program Files\ncafé\n日本語\nr%C3%A9sum%C3%A9\na%20b\n%41\nx%25y\ndir/sub/\n".encode()
    prepared = wordlist.prepare(write(tmp_path, data))
    assert entries(prepared) == [
        "Program Files",
        "café",
        "日本語",
        "résumé",
        "a b",
        "A",
        "x%y",
        "dir/sub/",
    ]
    urls = [wordlist.request_url(ORIGIN, "/" + item) for item in entries(prepared)]
    assert urls[0] == ORIGIN + "/Program%20Files"
    assert urls[1] == ORIGIN + "/caf%C3%A9"
    assert urls[6] == ORIGIN + "/x%25y"
    assert urls[7].endswith("/dir/sub/")


def test_invalid_utf8_lines_are_reported_not_fatal(tmp_path):
    prepared = wordlist.prepare(write(tmp_path, b"admin\n\xff\xfe\nlogin\n"))
    assert entries(prepared) == ["admin", "login"]
    assert prepared.rejected_total == 1 and "encoding" in prepared.rejected_by_category


def test_overlong_lines_are_skipped_without_reading_them_whole(tmp_path):
    big = b"x" * (3 * 1024 * 1024)
    prepared = wordlist.prepare(write(tmp_path, b"admin\n" + big + b"\nlogin\n" + big))
    assert entries(prepared) == ["admin", "login"]
    assert prepared.rejected_by_category == {"length": 2}


def test_local_wordlist_can_live_anywhere_and_is_never_modified(tmp_path):
    outside = tmp_path / "somewhere" / "else"
    outside.mkdir(parents=True)
    path = write(outside, dirb_style(), "common.txt")
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    prepared = wordlist.prepare(path)
    assert prepared.resolved == str(path.resolve())
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
    assert prepared.sha256 == wordlist.hashlib.sha256(before[0]).hexdigest()
    os.chmod(path, 0o444)
    assert wordlist.prepare(path).entries == prepared.entries


def test_wordlist_must_be_a_readable_regular_file(tmp_path):
    for target in (tmp_path, tmp_path / "missing.txt"):
        with pytest.raises(ExecutionError):
            wordlist.prepare(target)


# --- Size ---------------------------------------------------------------------------------


def test_large_wordlists_are_streamed_beyond_the_old_50000_limit(tmp_path):
    count = 200_000
    path = write(tmp_path, b"".join(b"entry-%d\n" % number for number in range(count)))
    prepared = wordlist.prepare(path)
    assert prepared.entries == count and prepared.rejected_total == 0
    assert web.DirOptions().requests(prepared.entries) == count
    assert web.DirOptions(extensions=("php", "txt")).requests(prepared.entries) == 3 * count


def test_request_limit_is_configurable_and_bounded(tmp_path):
    path = write(tmp_path, b"".join(b"w%d\n" % number for number in range(1000)))
    with pytest.raises(ExecutionError, match="max-requests"):
        wordlist.prepare(path, max_requests=999)
    assert wordlist.prepare(path, max_requests=1000).entries == 1000
    with pytest.raises(ExecutionError, match="max-requests"):
        web.DirOptions(extensions=("php",), max_requests=1500).requests(1000)
    for invalid in (0, wordlist.HARD_MAX_REQUESTS + 1):
        with pytest.raises(ExecutionError):
            web.DirOptions(max_requests=invalid).validate()
    assert web.DirOptions(max_requests=5_000_000).validate().max_requests == 5_000_000


# --- Base paths and groups ---------------------------------------------------------------


def test_base_path_keeps_relative_entries_below_it_and_reaches_outside_it(tmp_path):
    data = b"admin\n.git\n@\n/login\n/app/inside\n/app/\n/.well-known/security.txt\n/outside/deep\n"
    prepared = wordlist.prepare(write(tmp_path, data))
    below, root = prepared.groups(ORIGIN + "/app/")
    assert below.url == ORIGIN + "/app/" and root.url == ORIGIN
    assert below.words.decode().split("\n")[:-1] == ["admin", ".git", "@", "inside"]
    assert root.words.decode().split("\n")[:-1] == [
        "login",
        ".well-known/security.txt",
        "outside/deep",
    ]
    assert below.count == 4 and root.count == 3


def test_origin_only_url_has_one_group_and_absolute_entries_join_it(tmp_path):
    prepared = wordlist.prepare(write(tmp_path, b"admin\n/login\n"))
    (group,) = prepared.groups(ORIGIN)
    assert group.url == ORIGIN and group.words == b"admin\nlogin\n"


def test_only_absolute_entries_with_a_base_path_make_a_single_root_group(tmp_path):
    prepared = wordlist.prepare(write(tmp_path, b"/one\n/two/x\n"))
    (group,) = prepared.groups(ORIGIN + "/app/")
    assert group.url == ORIGIN and group.count == 2


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.10:8080/app/",
        "http://192.0.2.10:8080/app",
        "http://192.0.2.10/a/b/c/",
        "http://192.0.2.10/.hidden/",
        "http://192.0.2.10/@x/",
        "https://192.0.2.10:8443/app%20x/",
    ],
)
def test_base_paths_are_accepted_for_the_authorized_ip(url):
    assert web.endpoint("192.0.2.10", url).startswith(url.split("/", 3)[0])


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.10/../x",
        "http://192.0.2.10/a/../b/",
        "http://192.0.2.10/%2e%2e/",
        "http://192.0.2.10/a/%2e%2e/b",
        "http://192.0.2.11:8080/app/",
        "http://outside.test/app/",
        "http://u:p@192.0.2.10/app/",
        "http://192.0.2.10/app/?q=1",
        "http://192.0.2.10/app/#x",
        "http://192.0.2.10%2f@outside.test/",
        "ftp://192.0.2.10/app/",
        "http://192.0.2.10/a\\b/",
    ],
)
def test_base_paths_cannot_change_scope_or_traverse(url):
    with pytest.raises(ExecutionError):
        web.endpoint("192.0.2.10", url)


def test_plan_never_puts_wordlist_content_on_the_command_line(tmp_path):
    prepared = wordlist.prepare(write(tmp_path, b"@\n;id\n$(reboot)\n`x`\na&b\n|c\n.git\n"))
    (group,) = prepared.groups(ORIGIN)
    arguments = web.plan("gobuster", "directories", group.url, tmp_path / "w.txt", web.DirOptions())
    assert not set(group.words.decode().split("\n")) & set(arguments)
    assert arguments[arguments.index("--wordlist") + 1] == str(tmp_path / "w.txt")
    assert "--quiet" not in arguments and "--follow-redirect" not in arguments
