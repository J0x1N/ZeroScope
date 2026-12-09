#!/usr/bin/env python3
"""Build and verify a platform-specific wheelhouse, then install it offline with pipx."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "SHA256SUMS"


def run(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def sha(path):
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def git(*args):
    return run(["git", "-C", str(ROOT), *args], stdout=subprocess.PIPE).stdout.strip()


def source_hash():
    names = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    ).split(b"\0")
    hasher = hashlib.sha256()
    for raw in sorted(set(filter(None, names))):
        path = ROOT / os.fsdecode(raw)
        if path.is_symlink():
            raise ValueError(f"Source symlink not supported: {path}")
        if path.is_file():
            hasher.update(raw + b"\0" + bytes.fromhex(sha(path)))
    return hasher.hexdigest()


def pip_environment():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PIP_")}
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    return env


def check_locks():
    cases = (
        ("runtime.txt", ["--no-emit-project", "--no-dev"]),
        ("development.txt", ["--no-emit-project", "--extra", "dev"]),
        ("build.txt", ["--only-group", "release"]),
    )
    for name, options in cases:
        result = run(
            ["uv", "export", "--locked", "--offline", "--no-header", *options],
            cwd=ROOT,
            stdout=subprocess.PIPE,
        ).stdout
        if result != (ROOT / "requirements" / name).read_text(encoding="utf-8"):
            raise ValueError(f"Lock export is out of date: requirements/{name}")


def build(output, allow_dirty):
    output = output.resolve()
    if output.exists():
        raise ValueError(f"Output already exists: {output}")
    check_locks()
    dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
    if dirty and not allow_dirty:
        raise ValueError("Working tree is dirty; commit it or explicitly use --allow-dirty")
    source = source_hash()
    commit = git("rev-parse", "HEAD")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    env = pip_environment()
    env["SOURCE_DATE_EPOCH"] = git("show", "-s", "--format=%ct", "HEAD")
    with tempfile.TemporaryDirectory(prefix="zeroscope-build-") as temporary:
        tmp = Path(temporary)
        venv = tmp / "venv"
        run([sys.executable, "-m", "venv", str(venv)])
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--require-hashes",
                "--only-binary=:all:",
                "-r",
                str(ROOT / "requirements/build.txt"),
            ],
            env=env,
        )
        stage = tmp / "bundle"
        wheelhouse = stage / "wheels"
        wheelhouse.mkdir(parents=True)
        run(
            [
                str(python),
                "-m",
                "pip",
                "download",
                "--require-hashes",
                "--only-binary=:all:",
                "--dest",
                str(wheelhouse),
                "-r",
                str(ROOT / "requirements/runtime.txt"),
            ],
            env=env,
        )
        run(
            [
                str(python),
                "-m",
                "pip",
                "wheel",
                "--no-build-isolation",
                "--no-deps",
                "--wheel-dir",
                str(wheelhouse),
                str(ROOT),
            ],
            env=env,
        )
        wheels = sorted(p.name for p in wheelhouse.glob("*.whl"))
        app = [p for p in wheels if p.lower().startswith("zeroscope-")]
        if len(app) != 1:
            raise ValueError("Expected exactly one ZeroScope wheel")
        if source_hash() != source:
            raise ValueError("Source tree changed during build")
        shutil.copyfile(ROOT / "requirements/runtime.txt", stage / "runtime.txt")
        shutil.copyfile(Path(__file__), stage / "release.py")
        metadata = {
            "project": "zeroscope",
            "version": project["version"],
            "git_commit": commit,
            "git_dirty": dirty,
            "source_sha256": source,
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "python_tag": sys.implementation.cache_tag,
            "system": platform.system(),
            "machine": platform.machine(),
            "app_wheel": app[0],
            "wheels": wheels,
            "build_backend": "setuptools==84.2.1",
        }
        (stage / "release.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        files = sorted(p for p in stage.rglob("*") if p.is_file())
        (stage / MANIFEST).write_text(
            "".join(f"{sha(p)}  {p.relative_to(stage).as_posix()}\n" for p in files),
            encoding="utf-8",
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(stage, output)
    print(f"Bundle: {output}\nManifest SHA-256: {sha(output / MANIFEST)}")
    if dirty:
        print("Candidate only: source tree was dirty; not a clean-commit stable release.")


def verify(bundle, expected=None):
    bundle = bundle.resolve()
    manifest = bundle / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Manifest missing or unsafe")
    actual = sha(manifest)
    if expected is not None and (not re.fullmatch(r"[0-9a-f]{64}", expected) or actual != expected):
        raise ValueError("Manifest SHA-256 does not match the independently supplied value")
    recorded = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n]+)", line)
        if not match:
            raise ValueError("Invalid manifest line")
        checksum, name = match.groups()
        path = PurePosixPath(name)
        if path.is_absolute() or any(part in ("", ".", "..") for part in name.split("/")):
            raise ValueError(f"Unsafe manifest path: {name}")
        if "\\" in name or ":" in name or name == MANIFEST or name in recorded:
            raise ValueError(f"Invalid or duplicate manifest entry: {name}")
        recorded[name] = checksum
    if not {"release.json", "runtime.txt", "release.py"} <= recorded.keys():
        raise ValueError("Required bundle files are absent from manifest")
    actual_files = set()
    for path in bundle.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Bundle contains a symlink: {path}")
        if path.is_file() and path != manifest:
            actual_files.add(path.relative_to(bundle).as_posix())
    if actual_files != recorded.keys():
        raise ValueError(
            f"Bundle files differ from manifest: {sorted(actual_files ^ recorded.keys())}"
        )
    for name, checksum in recorded.items():
        if sha(bundle / name) != checksum:
            raise ValueError(f"Hash mismatch: {name}")
    metadata = json.loads((bundle / "release.json").read_text(encoding="utf-8"))
    if not isinstance(metadata, dict) or not all(
        isinstance(metadata.get(key), str) and metadata[key] for key in ("project", "version")
    ):
        raise ValueError("Invalid release metadata")
    wheels = metadata.get("wheels")
    if (
        not isinstance(wheels, list)
        or not wheels
        or any(
            not isinstance(w, str) or Path(w).name != w or not w.endswith(".whl") for w in wheels
        )
    ):
        raise ValueError("Invalid wheel inventory")
    if set(wheels) != {
        name.removeprefix("wheels/") for name in recorded if name.startswith("wheels/")
    }:
        raise ValueError("Wheel inventory mismatch")
    if metadata.get("app_wheel") not in wheels or not metadata["app_wheel"].startswith(
        "zeroscope-"
    ):
        raise ValueError("ZeroScope wheel is missing")
    return metadata, actual


def install(bundle, expected, pipx):
    bundle = bundle.resolve()
    metadata, _ = verify(bundle, expected)
    if (metadata.get("system"), metadata.get("machine"), metadata.get("python_tag")) != (
        platform.system(),
        platform.machine(),
        sys.implementation.cache_tag,
    ):
        raise ValueError(
            "Bundle does not match this OS, architecture and Python implementation/minor"
        )
    env = pip_environment()
    env.update(
        PIP_NO_INDEX="1",
        PIP_NO_CACHE_DIR="1",
        PIP_ONLY_BINARY=":all:",
        PIP_FIND_LINKS=(bundle / "wheels").as_uri(),
    )
    run(
        [
            pipx,
            "install",
            "--backend",
            "pip",
            "--skip-maintenance",
            "--fetch-python",
            "never",
            "--python",
            sys.executable,
            str(bundle / "wheels" / metadata["app_wheel"]),
        ],
        env=env,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    make = sub.add_parser("build")
    make.add_argument("output", type=Path)
    make.add_argument("--allow-dirty", action="store_true")
    check = sub.add_parser("verify")
    check.add_argument("bundle", type=Path)
    check.add_argument("--expected-manifest-sha256")
    deploy = sub.add_parser("install")
    deploy.add_argument("bundle", type=Path)
    deploy.add_argument("--expected-manifest-sha256", required=True)
    deploy.add_argument("--pipx", default="pipx")
    args = parser.parse_args()
    try:
        if args.action == "build":
            build(args.output, args.allow_dirty)
        elif args.action == "verify":
            metadata, checksum = verify(args.bundle, args.expected_manifest_sha256)
            print(f"Verified manifest {checksum}; {metadata['project']} {metadata['version']}")
            if args.expected_manifest_sha256 is None:
                print("Warning: manifest hash was not independently checked.")
        else:
            install(args.bundle, args.expected_manifest_sha256, args.pipx)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Release error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
