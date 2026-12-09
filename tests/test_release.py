"""Offline release inventory, integrity and installation safeguards."""

import json
import platform
import sys

import pytest

from scripts import release


def bundle(tmp_path):
    root = tmp_path / "bundle"
    wheels = root / "wheels"
    wheels.mkdir(parents=True)
    app = "zeroscope-0.1.0-py3-none-any.whl"
    (wheels / app).write_bytes(b"test wheel")
    (wheels / "dep-1.0-py3-none-any.whl").write_bytes(b"test dependency")
    (root / "runtime.txt").write_text("dep==1.0\n")
    (root / "release.py").write_text("# verifier\n")
    metadata = {
        "project": "zeroscope",
        "version": "0.1.0",
        "app_wheel": app,
        "wheels": [app, "dep-1.0-py3-none-any.whl"],
        "system": platform.system(),
        "machine": platform.machine(),
        "python_tag": sys.implementation.cache_tag,
    }
    (root / "release.json").write_text(json.dumps(metadata))
    make_manifest(root)
    return root


def make_manifest(root):
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.name != release.MANIFEST)
    (root / release.MANIFEST).write_text(
        "".join(f"{release.sha(p)}  {p.relative_to(root).as_posix()}\n" for p in files)
    )


def test_verification_requires_exact_inventory_and_hashes(tmp_path):
    root = bundle(tmp_path)
    expected = release.sha(root / release.MANIFEST)
    assert release.verify(root, expected)[0]["version"] == "0.1.0"
    wheel = next((root / "wheels").glob("dep*.whl"))
    wheel.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Hash mismatch"):
        release.verify(root, expected)
    wheel.unlink()
    with pytest.raises(ValueError, match="differ from manifest"):
        release.verify(root, expected)
    (root / "extra.whl").write_bytes(b"unexpected")
    with pytest.raises(ValueError, match="differ from manifest"):
        release.verify(root, expected)


def test_changed_manifest_rejected_before_install(tmp_path, monkeypatch):
    root = bundle(tmp_path)
    expected = release.sha(root / release.MANIFEST)
    (root / release.MANIFEST).write_text((root / release.MANIFEST).read_text() + "\n")
    monkeypatch.setattr(release, "run", lambda *a, **k: pytest.fail("must not execute pipx"))
    with pytest.raises(ValueError, match="independently supplied"):
        release.install(root, expected, "pipx")


@pytest.mark.parametrize("name", ["../escape", "/etc/passwd", "C:/outside", "wheels/../x"])
def test_unsafe_manifest_path_rejected(tmp_path, name):
    root = bundle(tmp_path)
    with (root / release.MANIFEST).open("a") as stream:
        stream.write(f"{'0' * 64}  {name}\n")
    with pytest.raises(ValueError, match="Unsafe|Invalid"):
        release.verify(root)


def test_incompatible_platform_is_rejected_before_pipx(tmp_path, monkeypatch):
    root = bundle(tmp_path)
    metadata = json.loads((root / "release.json").read_text())
    metadata["system"] = "DifferentOS"
    (root / "release.json").write_text(json.dumps(metadata))
    make_manifest(root)
    monkeypatch.setattr(release, "run", lambda *a, **k: pytest.fail("must not execute pipx"))
    with pytest.raises(ValueError, match="does not match"):
        release.install(root, release.sha(root / release.MANIFEST), "pipx")


def test_install_forces_offline_pip_and_existing_python(tmp_path, monkeypatch):
    root = bundle(tmp_path)
    calls = []
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://invalid.example")
    monkeypatch.setattr(release, "run", lambda *a, **kw: calls.append((a, kw)))
    release.install(root, release.sha(root / release.MANIFEST), "pipx")
    args, kwargs = calls[0]
    command, env = args[0], kwargs["env"]
    assert "--skip-maintenance" in command and "--backend" in command
    assert command[command.index("--fetch-python") + 1] == "never"
    assert env["PIP_NO_INDEX"] == "1" and env["PIP_NO_CACHE_DIR"] == "1"
    assert env["PIP_ONLY_BINARY"] == ":all:" and "PIP_EXTRA_INDEX_URL" not in env


def test_invalid_metadata_is_reported_as_corruption(tmp_path):
    root = bundle(tmp_path)
    (root / "release.json").write_text("[]")
    make_manifest(root)
    with pytest.raises(ValueError, match="Invalid release metadata"):
        release.verify(root, release.sha(root / release.MANIFEST))
