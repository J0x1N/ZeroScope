"""Faster code paths must give exactly the answers of the code they replaced.

Each shortcut added for speed is checked here against the previous implementation, kept below as
the reference, on fixed hand-written cases and on a large seeded random corpus.
"""

import hashlib
import html
import random
import re
import time
import unicodedata

import pytest

from zeroscope.execution import wordlist
from zeroscope.execution.nmap import ExecutionError
from zeroscope.findings.model import Finding, canonical
from zeroscope.reporting import reports
from zeroscope.storage.views import target_key

BACKSLASH = chr(92)
ESCAPE, RLO, ZWSP, LSEP, LONG_S, KELVIN = (
    chr(n) for n in (0x1B, 0x202E, 0x200B, 0x2028, 0x17F, 0x212A)
)


# --- reference: the report text functions before the fast paths ---------------------------------


def reference_redact(value):
    text = str(value if value is not None else "—")
    text = re.sub(
        r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n]*",
        r"\1: [REDACTED]",
        text,
    )
    text = re.sub(r"(?i)(https?://)[^/@\s]+@", r"\1[REDACTED]@", text)
    text = re.sub(
        r"(?i)([a-z0-9_-]*(?:password|passwd|pwd|token|secret|api[_-]?key|session(?:id)?|sessid"
        r"|credential|jwt)[a-z0-9_-]*)([\"']?\s*[:=]\s*[\"']?)([^\s,;&\"']+)",
        r"\1\2[REDACTED]",
        text,
    )
    return re.sub(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]+", r"\1 [REDACTED]", text)


def reference_md(value):
    value = reference_redact(value)
    value = "".join(" " if unicodedata.category(c) in reports.HIDDEN else c for c in value)
    value = html.escape(value, quote=True)
    return re.sub(r"([\\`*_{}\[\]()#+.!|>~-])", r"\\\1", value)


SECRET_WORDS = [
    "authorization",
    "Proxy-Authorization",
    "Cookie",
    "set-cookie",
    "token",
    "access_token",
    "PASSWORD",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "api_key",
    "api-key",
    "apikey",
    "session",
    "sessionid",
    "PHPSESSID",
    "credential",
    "jwt",
    "bearer",
    "Basic",
    LONG_S + "ecret",  # the long s matches "s" under case-insensitive matching
    "to" + KELVIN + "en",  # so does the Kelvin sign for "k"
]
FILLER = [
    ":",
    "=",
    " ",
    "&",
    ";",
    ",",
    "'",
    '"',
    "@",
    "http://",
    "https://user:pw@",
    "/",
    "-",
    "_",
    "abc",
    "123",
    "\n",
    "\r\n",
    "\t",
    ESCAPE + "[31m",
    RLO,
    ZWSP,
    LSEP,
    "<b>",
    "&amp;",
    "*",
    "[",
    "]",
    "(",
    ")",
    "#",
    "!",
    "|",
    "~",
    ">",
    BACKSLASH,
    "`",
    "é",
    "漢",
    "—",
]


def corpus(seed, count, pieces, longest=14):
    generator = random.Random(seed)
    return [
        "".join(generator.choice(pieces) for _ in range(generator.randint(0, longest)))
        for _ in range(count)
    ]


FIXED_TEXT = [
    "",
    "plain text",
    "/admin 200",
    "GET /index.php",
    "Authorization: Bearer abc.def.ghi",
    "Cookie: PHPSESSID=abc123; path=/",
    "Set-Cookie: session=zzz",
    "http://user:hunter2@192.0.2.10/",
    "https://192.0.2.10/login?token=abc&x=1",
    "password=hunter2",
    '{"api_key": "abc", "name": "x"}',
    "basic dXNlcjpwYXNz",
    "ends with token",
    "TOKEN=" + "x" * 1500,
    "x" * 1500 + " token",
    "x" * 1500,
    "tab\tinside",
    "line\nbreak",
    ESCAPE + "[2J cleared",
    "a" + RLO + "b",
    "<script>alert(1)</script>",
    "a & b < c > d \" e ' f",
    "*bold* _it_ `code` [l](u) #h",
    None,
    42,
]


@pytest.mark.parametrize("value", FIXED_TEXT)
def test_redact_and_md_match_the_reference_on_fixed_cases(value):
    assert reports.redact(value) == reference_redact(value)
    assert reports.md(value) == reference_md(value)


def test_redact_and_md_match_the_reference_on_a_large_random_corpus():
    for text in corpus(1, 6000, SECRET_WORDS + FILLER) + corpus(2, 3000, FILLER, longest=30):
        assert reports.redact(text) == reference_redact(text), repr(text)
        assert reports.md(text) == reference_md(text), repr(text)


def test_redaction_time_grows_with_the_length_of_the_text_not_with_its_square():
    """A long run of name characters used to take minutes (4,000 of them took 1.4 s)."""
    started = time.perf_counter()
    for text in (
        "a" * 400_000 + " token",
        ("token" + "a" * 100) * 4000,
        "a" * 400_000 + "token=" + "b" * 400_000,
        "-" * 400_000,
        ("api-" * 100_000) + " x",
    ):
        reports.redact(text)
        reports.md(text)
    assert time.perf_counter() - started < 20


def test_redaction_still_hides_what_it_must():
    cases = {
        "Authorization: Bearer abc": "Authorization: [REDACTED]",
        "Cookie: PHPSESSID=abc123": "Cookie: [REDACTED]",
        "http://user:pw@host/": "http://[REDACTED]@host/",
        "password=hunter2": "password=[REDACTED]",
        "api_key: abc": "api_key: [REDACTED]",
        "basic dXNlcjpwYXNz": "basic [REDACTED]",
        LONG_S + "ecret=abc": LONG_S + "ecret=[REDACTED]",
    }
    for text, expected in cases.items():
        assert reports.redact(text) == expected


# --- reference: wordlist checks ------------------------------------------------------------------


WORD_PIECES = [
    "a",
    "B",
    "0",
    "admin",
    "wp-content",
    ".git",
    ".well-known",
    ".",
    "..",
    "...",
    "/",
    "//",
    "-",
    "_",
    "~",
    "%2e",
    "%2E%2e",
    "%2f",
    "%5c",
    "%00",
    "%",
    "%zz",
    "%e9",
    BACKSLASH,
    "?",
    "#",
    ":",
    ";",
    "..;",
    " ",
    "\t",
    "é",
    "http://",
    "x@y",
    RLO,
    ESCAPE,
    "。",
    "．",
    "／",
]


def outcome(function, *arguments):
    try:
        return ("value", function(*arguments))
    except wordlist.Reject as exc:
        return ("reject", exc.category)
    except ExecutionError as exc:
        return ("refuse", str(exc))
    except ValueError as exc:  # urllib refuses an impossible port; the answer must not change
        return ("error", str(exc))


def test_normalize_matches_the_complete_checks_on_a_large_random_corpus():
    for text in corpus(3, 25_000, WORD_PIECES, longest=9):
        assert outcome(wordlist.normalize, text) == outcome(wordlist._normalize_slow, text), repr(
            text
        )


@pytest.mark.parametrize(
    "text",
    [
        "admin",
        "/admin",
        "wp-content/uploads/",
        ".git",
        "/.well-known/security.txt",
        "a//b",
        "~root",
        "file.tar.gz",
        "x" * wordlist.MAX_ENTRY_CHARS,
        "x" * (wordlist.MAX_ENTRY_CHARS + 1),
        "..",
        "a/./b",
        "a/../b",
        "a/.../b",
        "/",
        "//host",
        "a b",
        " padded ",
        "a;b",
    ],
)
def test_normalize_fixed_cases(text):
    assert outcome(wordlist.normalize, text) == outcome(wordlist._normalize_slow, text)


def test_common_entries_take_the_plain_shortcut_and_unusual_ones_do_not():
    for text in ("admin", ".git", "wp-content/uploads", "robots.txt", "a-b_c~d", "/etc"):
        assert wordlist.PLAIN_ENTRY.fullmatch(text), text
    for text in ("a b", "a%2fb", "a;b", "a:b", "a?b", "é", "a" + BACKSLASH + "b", "//x", "/", ""):
        assert not wordlist.PLAIN_ENTRY.fullmatch(text), repr(text)
    assert wordlist.normalize("admin") == (False, "admin")
    assert wordlist.normalize("/admin") == (True, "admin")


ORIGINS = [
    "http://192.0.2.10",
    "https://192.0.2.10:8443",
    "http://[2001:db8::1]:80",
    "http://user@192.0.2.10",
    "http://user:pw@192.0.2.10",
    "http://192.0.2.10/",
    "http://192.0.2.10?x=1",
    "http://192.0.2.10#frag",
    "ftp://192.0.2.10",
    "http://192.0.2.10:99999",
]


def test_request_url_matches_the_reference_for_every_origin_and_path():
    paths = ["/" + text for text in corpus(4, 600, WORD_PIECES, longest=7)] + corpus(
        5, 100, WORD_PIECES
    )
    paths += ["/", "/a", "/a/b/", "/.git", "/a..b", "/%41", "/a b", "no-slash", ""]
    for origin in ORIGINS:
        wordlist._origin_keeps_plain_paths.cache_clear()
        for path in paths:
            assert outcome(wordlist.request_url, origin, path) == outcome(
                wordlist._request_url_slow, origin, path
            ), (origin, path)


def test_a_bad_origin_is_refused_even_for_plain_paths():
    for origin in ("http://user@192.0.2.10", "http://192.0.2.10/", "http://192.0.2.10?x=1"):
        with pytest.raises(ExecutionError, match="leave the authorized origin"):
            wordlist.request_url(origin, "/admin")
    assert (
        wordlist.request_url("http://192.0.2.10:80", "/admin/x") == "http://192.0.2.10:80/admin/x"
    )


def make_list(tmp_path, text):
    path = tmp_path / "words.txt"
    path.write_text(text, encoding="utf-8")
    return wordlist.prepare(path)


def test_groups_are_computed_once_per_base_url_and_cannot_be_altered_from_outside(tmp_path):
    words = make_list(tmp_path, "admin\n/admin/login\n/other\nbackup\n")
    first = words.groups("http://192.0.2.10/admin")
    assert [(g.url, g.count) for g in first] == [
        ("http://192.0.2.10/admin/", 3),
        ("http://192.0.2.10", 1),
    ]
    first.clear()  # a caller changing its own list must not change what the next one gets
    second = words.groups("http://192.0.2.10/admin")
    assert len(second) == 2 and second is not first
    assert words.groups("http://192.0.2.10")[0].url == "http://192.0.2.10"
    assert words.groups("http://192.0.2.10/admin") == second


def test_prepare_reports_the_same_counts_as_before(tmp_path):
    words = make_list(
        tmp_path,
        "# comment\n\nadmin\nadmin\n/api\n..\na?b\nhttp://x/\n.git\nname with space\n"
        "%2e%2e/x\nok/ok\n",
    )
    assert (words.entries, words.duplicates, words.comments, words.blank) == (5, 1, 1, 1)
    assert words.rejected_by_category == {"traversal": 2, "query": 1, "authority": 1}
    assert words.relative.decode().split("\n")[:-1] == ["admin", ".git", "name with space", "ok/ok"]
    assert words.absolute.decode().split("\n")[:-1] == ["api"]


# --- findings and views --------------------------------------------------------------------------


def test_finding_identity_is_stable_and_cached():
    item = Finding("rule", ("a", 1), "192.0.2.10", None, "cat", "title", "text", [])
    expected = hashlib.sha256(canonical(["rule", ("a", 1)]).encode()).hexdigest()
    assert item.id == expected == item.id
    assert Finding("rule", ("a", 2), None, None, "c", "t", "d", []).id != expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("Example.TEST", "example.test"),
        ("192.0.2.010", "192.0.2.010"),
    ],
)
def test_target_key_is_the_same_with_the_cache(value, expected):
    assert target_key(value) == expected == target_key(value)


def test_analysis_is_repeatable_and_keeps_its_rows(tmp_path):
    from overview_data import populate

    from zeroscope.findings.engine import analyze, read_findings

    root = populate(tmp_path / "work", runs=False)
    count = analyze(root)
    first = [(row["id"], row["rule"], row["values_json"]) for row in read_findings(root)]
    assert count == len(first) and count > 5
    assert analyze(root) == count
    assert [(row["id"], row["rule"], row["values_json"]) for row in read_findings(root)] == first
