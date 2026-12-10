"""Obsidian vault layout: readable folder names, no collisions, intact links and identifiers.

Everything is synthetic and local; no network or process is started.
"""

import hashlib
import inspect
import json
import re
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import overview_data as synthetic
import pytest

from zeroscope.core.observations import ImportDataError
from zeroscope.parsers import nmap
from zeroscope.reporting import vault as naming
from zeroscope.reporting.reports import BEGIN, END, export_obsidian
from zeroscope.storage.database import DATABASE

LINK = re.compile(r"\]\(([^)#\s]+\.md)(?:#([^)]*))?\)")
CALLOUT = re.compile(r"^> \[!([a-z]+)\]", re.M)


def workspaces_of(vault: Path) -> list[str]:
    return sorted(p.name for p in (vault / "ZeroScope" / "Workspaces").iterdir() if p.is_dir())


def new_vault(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    vault.mkdir()
    return vault


def check_links(folder: Path) -> int:
    """Every relative link between the notes of one workspace folder resolves, anchors too."""
    checked = 0
    for document in folder.rglob("*.md"):
        text = document.read_text(encoding="utf-8")
        for path, anchor in LINK.findall(text):
            linked = (document.parent / path).resolve()
            assert linked.is_file() and linked.is_relative_to(folder), (document, path)
            if anchor:
                assert f'id="{anchor}"' in linked.read_text(encoding="utf-8"), (document, anchor)
            checked += 1
    return checked


def second_target(root: Path, address: str = "192.0.2.20") -> None:
    xml = (
        '<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>'
        f'<address addr="{address}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" method="table" conf="3"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()
    synthetic.store(root, "nmap", xml, "zeroscope:port-label:second", nmap.parse(xml))


def test_first_second_and_third_workspace_of_one_address_get_their_own_folder(tmp_path):
    vault = new_vault(tmp_path)
    roots = [synthetic.populate(tmp_path / f"scan{n}") for n in (1, 2, 3)]
    notes = [export_obsidian(root, vault, None, "es") for root in roots]
    assert workspaces_of(vault) == ["192.0.2.10", "192.0.2.10 (2)", "192.0.2.10 (3)"]
    assert [path.parent.name for path in notes] == workspaces_of(vault)
    for root, note in zip(roots, notes, strict=True):
        record = json.loads((note.parent / naming.MARKER).read_text(encoding="utf-8"))
        assert record["workspace_id"] == naming.workspace_identity(root)
        assert record["label"] == note.parent.name and record["previous_folder"] is None
    assert len({naming.workspace_identity(root) for root in roots}) == 3


def test_exporting_the_same_workspace_again_updates_its_folder_and_keeps_notes(tmp_path):
    vault = new_vault(tmp_path)
    first = synthetic.populate(tmp_path / "scan1")
    second = synthetic.populate(tmp_path / "scan2")
    one = export_obsidian(first, vault, None, "es")
    two = export_obsidian(second, vault, None, "es")
    one.write_text(one.read_text(encoding="utf-8") + "\nMis notas\n", encoding="utf-8")
    again = export_obsidian(first, vault, None, "es")
    export_obsidian(second, vault, None, "es")
    assert again == one and two.parent.name == "192.0.2.10 (2)"
    assert workspaces_of(vault) == ["192.0.2.10", "192.0.2.10 (2)"]
    assert "Mis notas" in one.read_text(encoding="utf-8")
    assert "Mis notas" not in two.read_text(encoding="utf-8")
    text = one.read_text(encoding="utf-8")
    assert text.count(BEGIN) == text.count(END) == 1


def test_internal_identifiers_database_and_evidence_are_not_touched(tmp_path):
    root = synthetic.populate(tmp_path / "scan")
    database = root / DATABASE
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    events = (root / ".zeroscope" / "audit").exists()
    vault = new_vault(tmp_path)
    note = export_obsidian(root, vault, None, "es")
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before
    assert (root / ".zeroscope" / "audit").exists() == events
    identity = hashlib.sha256(str(root).encode()).hexdigest()[:12]
    assert naming.workspace_identity(root) == identity
    manifest = (note.parent / "Evidence" / "manifest.md").read_text(encoding="utf-8")
    assert identity in manifest
    with closing(sqlite3.connect(database)) as connection:
        digests = {row[0] for row in connection.execute("SELECT sha256 FROM imports")}
    assert digests and all(value in manifest for value in digests)


def test_links_between_overview_targets_findings_and_evidence_resolve(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    second_target(root)
    note = export_obsidian(root, vault, "192.0.2.20", "es")
    folder = note.parent.parent
    assert note.parent.name == "Targets" and note.is_file()
    names = {path.relative_to(folder).parts[0] for path in folder.rglob("*.md")}
    assert names == {"Overview.md", "Evidence", "Targets"}
    assert check_links(folder) > 20
    target_notes = list((folder / "Targets").glob("*.md"))
    assert len(target_notes) == 2
    assert any("](../Evidence/manifest.md#evidence-" in n.read_text() for n in target_notes)
    # Two targets have no "main" one: the folder name is neutral, not the busiest address.
    assert folder.name == "multi-target"


def test_callouts_are_native_and_the_markup_has_no_styles(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    note = export_obsidian(root, vault, None, "es")
    kinds = set()
    for document in note.parent.rglob("*.md"):
        text = document.read_text(encoding="utf-8")
        assert "<style" not in text and "<script" not in text and "\x1b" not in text
        assert not re.search(r"\bstyle=|<font|\{\.", text)
        kinds |= set(CALLOUT.findall(text))
        lines = text.splitlines()
        for index, line in enumerate(lines):
            if CALLOUT.match(line):
                for following in lines[index + 1 :]:
                    if not following.strip():
                        break
                    assert following.startswith(">"), (document, following)
    assert kinds <= {"info", "success", "warning", "danger", "note"}
    assert {"info", "success", "warning", "note"} <= kinds


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("192.0.2.10", "192.0.2.10"),
        ("::1", "__1"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001_db8__1"),
        ("fe80::1%eth0", "fe80__1"),
        ("fe80::1%../../x", "fe80__1"),
        ("Host.Example.COM", "Host.Example.COM"),
        ("../../etc/passwd", "_.._etc_passwd"),
        ('a/b\\c:d*e?f"g<h>i|j', "a_b_c_d_e_f_g_h_i_j"),
        ("con", "_con"),
        ("NUL.txt", "_NUL.txt"),
        ("lpt1.lab", "_lpt1.lab"),
        ("...hidden", "hidden"),
        ("trailing. . ", "trailing._"),
        ("  ", "0123456789ab"),
        ("....", "0123456789ab"),
        ("", "0123456789ab"),
        (None, "0123456789ab"),
        ("名前", "0123456789ab"),
    ],
)
def test_folder_names_use_a_safe_alphabet_and_never_escape(target, expected):
    label = naming.folder_label(target, "0123456789ab")
    assert label == expected
    assert re.fullmatch(r"[A-Za-z0-9._-]+", label) and len(label) <= naming.MAX_LABEL
    assert not label.startswith(".") and not label.endswith((".", " "))
    assert "/" not in label and "\\" not in label and ":" not in label and label not in {".", ".."}


def test_the_folder_name_never_ranks_targets_against_each_other():
    chosen = naming.primary_target
    assert chosen({"192.0.2.10"}) == "192.0.2.10"
    assert chosen({"host.example"}) == "host.example"
    # Several targets: one neutral, deterministic name, whatever they are and however many.
    for group in (
        {"192.0.2.9", "192.0.2.10"},
        {"192.0.2.10", "192.0.2.9"},
        {"host.example", "2001:db8::1"},
        {"b.example", "a.example", "192.0.2.1"},
    ):
        assert chosen(group) == naming.MULTI == "multi-target"
    assert chosen(set()) is None and chosen({""}) is None
    # The decision takes no port data at all, so open-port counts cannot influence it.
    assert list(inspect.signature(chosen).parameters) == ["targets"]


def test_multi_target_workspaces_are_numbered_and_never_mixed(tmp_path):
    vault = new_vault(tmp_path)
    names = []
    for index in range(3):
        root = synthetic.populate(tmp_path / f"scan{index}")
        second_target(root, f"192.0.2.{20 + index}")
        names.append(export_obsidian(root, vault, None, "es").parent.name)
    assert names == ["multi-target", "multi-target (2)", "multi-target (3)"]


def test_a_workspace_that_gains_a_target_keeps_its_own_folder(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    first = export_obsidian(root, vault, None, "es").parent
    note = first / "My notes.md"
    note.write_text("mine\n", encoding="utf-8")
    second_target(root)
    again = export_obsidian(root, vault, None, "es")
    # Same workspace: the folder is found by its marker, so nothing is renamed or duplicated.
    assert first.name == "192.0.2.10" and again.parent == first
    assert note.read_text(encoding="utf-8") == "mine\n"
    assert len([p for p in (vault / "ZeroScope" / "Workspaces").iterdir() if p.is_dir()]) == 1


def test_ipv6_target_gets_a_windows_safe_folder(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    xml = synthetic.nmap_xml().replace(synthetic.TARGET.encode(), b"2001:db8::7")
    xml = xml.replace(b'addrtype="ipv4"', b'addrtype="ipv6"')
    data = nmap.parse(xml)
    base = init_empty(tmp_path / "v6")
    synthetic.store(base, "nmap", xml, "zeroscope:port-label:v6", data)
    note = export_obsidian(base, vault, None, "es")
    assert note.parent.name == "2001_db8__7"
    assert not set(note.parent.name) & set('<>:"/\\|?*')
    del root


def init_empty(path: Path) -> Path:
    from zeroscope.core.workspace import init_workspace

    return init_workspace(path)


def test_a_folder_that_is_not_ours_is_never_adopted_or_overwritten(tmp_path):
    vault = new_vault(tmp_path)
    workspaces = vault / "ZeroScope" / "Workspaces"
    own = workspaces / "192.0.2.10"
    own.mkdir(parents=True)
    (own / "Overview.md").write_text("my own notes\n", encoding="utf-8")
    broken = workspaces / "192.0.2.10 (2)"
    broken.mkdir()
    (broken / naming.MARKER).write_text("{not json", encoding="utf-8")
    forged = workspaces / "192.0.2.10 (3)"
    forged.mkdir()
    (forged / naming.MARKER).write_text(
        json.dumps({"format_version": 1, "workspace_id": "../../../x"}), encoding="utf-8"
    )
    huge = workspaces / "192.0.2.10 (4)"
    huge.mkdir()
    (huge / naming.MARKER).write_text(" " * 10_000, encoding="utf-8")
    root = synthetic.populate(tmp_path / "scan")
    note = export_obsidian(root, vault, None, "es")
    assert note.parent.name == "192.0.2.10 (5)"
    assert (own / "Overview.md").read_text(encoding="utf-8") == "my own notes\n"
    assert (broken / naming.MARKER).read_text(encoding="utf-8") == "{not json"
    assert not (own / naming.MARKER).exists()


def test_a_marker_that_is_a_link_or_a_directory_is_ignored(tmp_path):
    vault = new_vault(tmp_path)
    workspaces = vault / "ZeroScope" / "Workspaces"
    folder = workspaces / "192.0.2.10"
    folder.mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text(
        json.dumps({"format_version": 1, "workspace_id": "0123456789ab"}), encoding="utf-8"
    )
    (folder / naming.MARKER).symlink_to(outside)
    other = workspaces / "192.0.2.10 (2)"
    (other / naming.MARKER).mkdir(parents=True)
    assert naming.read_marker(folder) is None and naming.read_marker(other) is None


def test_a_renamed_folder_is_still_found_by_its_marker(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    note = export_obsidian(root, vault, None, "es")
    renamed = note.parent.rename(note.parent.with_name("Laboratorio principal"))
    other = synthetic.populate(tmp_path / "scan2")
    export_obsidian(other, vault, None, "es")
    again = export_obsidian(root, vault, None, "es")
    assert again.parent == renamed
    assert workspaces_of(vault) == ["192.0.2.10", "Laboratorio principal"]


def test_simultaneous_exports_never_share_or_lose_a_folder(tmp_path):
    vault = new_vault(tmp_path)
    roots = [synthetic.populate(tmp_path / f"scan{n}") for n in range(6)]
    results, errors = {}, []
    gate = threading.Barrier(len(roots))

    def run(index):
        try:
            gate.wait(timeout=10)
            results[index] = export_obsidian(roots[index], vault, None, "es")
        except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(n,)) for n in range(len(roots))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not errors, errors
    expected = ["192.0.2.10"] + [f"192.0.2.10 ({n})" for n in range(2, 7)]
    assert workspaces_of(vault) == sorted(expected)
    owners = {
        json.loads((folder / naming.MARKER).read_text())["workspace_id"]
        for folder in (vault / "ZeroScope" / "Workspaces").iterdir()
        if folder.is_dir()
    }
    assert owners == {naming.workspace_identity(root) for root in roots}
    for index, note in results.items():
        marker = json.loads((note.parent / naming.MARKER).read_text())
        assert marker["workspace_id"] == naming.workspace_identity(roots[index])
        check_links(note.parent)


def test_simultaneous_exports_of_one_workspace_use_one_folder(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    results, errors = [], []
    gate = threading.Barrier(5)

    def run():
        try:
            gate.wait(timeout=10)
            results.append(export_obsidian(root, vault, None, "es"))
        except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not errors, errors
    assert workspaces_of(vault) == ["192.0.2.10"] and len(set(results)) == 1
    text = results[0].read_text(encoding="utf-8")
    assert text.count(BEGIN) == text.count(END) == 1
    check_links(results[0].parent)


def legacy_copy(root: Path, vault: Path) -> Path:
    """What an older version left in the vault: a folder named after the identifier, no marker."""
    note = export_obsidian(root, vault, None, "es")
    legacy = note.parent.with_name(naming.workspace_identity(root))
    note.parent.rename(legacy)
    (legacy / naming.MARKER).unlink()
    return legacy


def test_a_legacy_hash_folder_keeps_being_used_and_is_not_modified_by_default(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    legacy = legacy_copy(root, vault)
    overview = legacy / "Overview.md"
    overview.write_text(overview.read_text(encoding="utf-8") + "\nMis notas\n", encoding="utf-8")
    note = export_obsidian(root, vault, None, "es")
    assert note.parent == legacy and workspaces_of(vault) == [legacy.name]
    assert not (legacy / naming.MARKER).exists()
    assert "Mis notas" in overview.read_text(encoding="utf-8")
    # Another workspace of the same address does not collide with it.
    other = export_obsidian(synthetic.populate(tmp_path / "scan2"), vault, None, "es")
    assert other.parent.name == "192.0.2.10"


def test_migrating_a_legacy_folder_is_a_reversible_rename_that_keeps_every_link(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    second_target(root)
    legacy = legacy_copy(root, vault)
    (legacy / "Overview.md").write_text(
        (legacy / "Overview.md").read_text(encoding="utf-8") + "\nMis notas\n", encoding="utf-8"
    )
    before = {p.relative_to(legacy): p.read_bytes() for p in legacy.rglob("*") if p.is_file()}
    note = export_obsidian(root, vault, None, "es", migrate_legacy=True)
    assert note.parent.name == "multi-target" and not legacy.exists()
    record = json.loads((note.parent / naming.MARKER).read_text(encoding="utf-8"))
    assert record["previous_folder"] == legacy.name
    assert record["workspace_id"] == naming.workspace_identity(root)
    assert "Mis notas" in (note.parent / "Overview.md").read_text(encoding="utf-8")
    check_links(note.parent)
    # Nothing but the managed blocks changed, and renaming back restores the old layout.
    after = {
        p.relative_to(note.parent): p
        for p in note.parent.rglob("*")
        if p.is_file() and p.name != naming.MARKER
    }
    assert set(after) == set(before)
    note.parent.rename(legacy)
    (legacy / naming.MARKER).unlink()
    assert naming.legacy_folder(vault / "ZeroScope" / "Workspaces", legacy.name) == legacy


def test_migration_picks_the_next_free_name_and_never_replaces_a_folder(tmp_path):
    vault = new_vault(tmp_path)
    other = synthetic.populate(tmp_path / "scan2")
    taken = export_obsidian(other, vault, None, "es").parent
    root = synthetic.populate(tmp_path / "scan")
    legacy = legacy_copy(root, vault)
    note = export_obsidian(root, vault, None, "es", migrate_legacy=True)
    assert note.parent.name == "192.0.2.10 (2)" and taken.name == "192.0.2.10"
    assert not legacy.exists() and (taken / naming.MARKER).is_file()


def test_failed_marker_write_during_migration_restores_the_old_name(tmp_path, monkeypatch):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    legacy = legacy_copy(root, vault)

    def refuse(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(naming, "_write_marker", refuse)
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, None, "es", migrate_legacy=True)
    assert legacy.is_dir() and workspaces_of(vault) == [legacy.name]


def test_a_failed_claim_leaves_no_half_made_folder(tmp_path, monkeypatch):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")

    def refuse(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(naming, "_write_marker", refuse)
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, None, "es")
    assert workspaces_of(vault) == []


def test_symbolic_links_in_the_vault_are_rejected(tmp_path):
    vault = new_vault(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (vault / "ZeroScope").symlink_to(elsewhere)
    root = synthetic.populate(tmp_path / "scan")
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, None, "es")
    assert list(elsewhere.iterdir()) == []


def test_unknown_language_creates_no_folder(tmp_path):
    vault = new_vault(tmp_path)
    root = synthetic.populate(tmp_path / "scan")
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, None, "fr")
    assert not (vault / "ZeroScope").exists()
