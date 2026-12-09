"""Deterministic audit archive generation, with private and shareable variants."""

import json
import zipfile
from importlib.metadata import requires, version
from pathlib import Path

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_private
from zeroscope.reporting.audit import digest, fingerprint, read_events
from zeroscope.reporting.reconciliation import inspect as inspect_audit
from zeroscope.reporting.reports import redact, report
from zeroscope.storage.database import evidence_state
from zeroscope.storage.views import read_view

EXTERNAL_TOOLS = frozenset(
    {"nmap", "curl", "gobuster", "dig", "ldapsearch", "python-ssl", "python-socket"}
)


def export_package(root: Path, output: Path, private: bool = False) -> None:
    view = read_view(root)
    events = read_events(root)
    check = inspect_audit(root)
    files: dict[str, bytes] = {}

    def add(name: str, content: str) -> None:
        files[name] = content.encode("utf-8")

    add("reports/overview.md", report(root))
    for target in sorted(view.known_targets):
        add(f"reports/targets/{digest(target.encode())}.md", report(root, target))
    manifest = []
    for row in view.imports:
        try:
            data, metadata = evidence_state(root, row["id"])
            state = metadata["state"]
        except ImportDataError:
            raise ImportDataError(f"Evidence #{row['id']} failed integrity verification.") from None
        manifest.append(
            {
                "id": row["id"],
                "kind": row["kind"],
                "sha256": row["sha256"],
                "imported_at": row["imported_at"],
                "integrity": state,
                "source_size": metadata["source_size"],
                **({"source": row["source_path"], "context": row["context"]} if private else {}),
                **({"bodies": metadata["bodies"]} if state == "omitted" else {}),
            }
        )
        if private and data is not None:
            files[f"evidence/{row['id']}.bin"] = data
    if private:
        evidence_root = (root / "evidence").resolve()
        for event in events:
            if event.get("tool") not in EXTERNAL_TOOLS:
                continue
            for entry in event.get("generated_files", []):
                path = Path(entry["path"])
                if path.is_symlink() or path.resolve().parent != evidence_root:
                    raise ImportDataError("External tool evidence path is unsafe.")
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    raise ImportDataError("External tool evidence is missing.") from exc
                if digest(data) != entry.get("sha256"):
                    raise ImportDataError("External tool evidence failed integrity verification.")
                files[f"evidence/external/{path.name}"] = data
    add("evidence/manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    add(
        "audit/integrity.json",
        json.dumps(
            {
                "status": check["status"],
                "issue_counts": {
                    kind: sum(item["kind"] == kind for item in check["issues"])
                    for kind in sorted({item["kind"] for item in check["issues"]})
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
    )
    if private:
        exported_events = events
    else:
        # Structured serialization followed by parsing ensures JSON remains well formed.
        def clean(value):
            if isinstance(value, str):
                return redact(value)
            if isinstance(value, list):
                return [clean(item) for item in value]
            if isinstance(value, dict):
                return {key: clean(item) for key, item in value.items()}
            return value

        exported_events = clean(events)
        for event in exported_events:
            args = event.get("arguments", [])
            hide_next = False
            for index, value in enumerate(args):
                if hide_next:
                    args[index] = "[REDACTED]"
                    hide_next = False
                elif isinstance(value, str) and value.startswith("-") and "=" not in value:
                    hide_next = any(
                        word in value.casefold()
                        for word in (
                            "password",
                            "passwd",
                            "token",
                            "secret",
                            "cookie",
                            "credential",
                            "api-key",
                        )
                    )
    add(
        "audit/events.json",
        json.dumps(exported_events, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )
    add(
        "inventory.json",
        json.dumps(
            {
                "zeroscope": version("zeroscope"),
                "declared_dependencies": sorted(requires("zeroscope") or []),
                "mode": "private" if private else "redacted",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
    )
    identities = sorted(
        {event["source_fingerprint"] for event in events if event.get("source_fingerprint")}
    )
    source_dir = root / ".zeroscope" / "audit" / "sources"
    for identity in identities:
        if len(identity) != 64 or any(c not in "0123456789abcdef" for c in identity):
            raise ImportDataError("Invalid source fingerprint in audit log.")
        directory = source_dir / identity
        if not directory.is_dir() or directory.is_symlink():
            raise ImportDataError("An audit source snapshot is missing.")
        snapshot = {
            p.relative_to(directory).as_posix(): p.read_bytes()
            for p in sorted(directory.rglob("*"))
            if p.is_file() and not p.is_symlink()
        }
        if fingerprint(snapshot) != identity:
            raise ImportDataError("An audit source snapshot failed verification.")
        if private:
            for name, data in snapshot.items():
                files[f"sources/{identity}/{name}"] = data
        add(
            f"sources/{identity}/SHA256SUMS",
            "".join(f"{digest(data)}  {name}\n" for name, data in sorted(snapshot.items())),
        )
    add(
        "README.txt",
        "ZeroScope audit documentation; manual review is required.\n"
        "The audit cannot guarantee that all original outputs were captured or retained.\n"
        + (
            "Private package: contains unredacted command output, source and original evidence.\n"
            if private
            else "Redacted package: source and original evidence are omitted; "
            "redaction may miss secrets. It is not a complete record of output.\n"
        )
        + "Source fingerprints identify captured files, not proof of loaded Python bytecode.\n"
        + "Intentionally omitted originals cannot be restored or verified from this package.\n"
        + "Events before audit logging was introduced cannot be reconstructed.\n",
    )
    add("SHA256SUMS", "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())))
    created = False
    if output.is_symlink():
        raise ImportDataError(f"Refusing to write through a symbolic link: {output}")
    try:
        # Created owner-only and never over an existing file or symbolic link.
        with open_private(output) as stream:
            created = True
            with zipfile.ZipFile(stream, "w") as archive:
                for name, data in sorted(files.items()):
                    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                    info.external_attr = 0o600 << 16
                    info.compress_type = zipfile.ZIP_STORED
                    archive.writestr(info, data)
    except OSError as exc:
        if created:
            output.unlink(missing_ok=True)  # Never leave a truncated archive that looks valid.
        raise ImportDataError(f"Cannot write audit archive: {exc}") from exc
