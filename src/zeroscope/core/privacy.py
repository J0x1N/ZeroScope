"""Private file creation and read-only inspection of workspace permissions."""

import os
import stat
from pathlib import Path


def reject_symlinks(path: Path) -> None:
    """Reject existing symbolic links in a write path, including parent directories."""
    path = Path(os.path.abspath(os.path.expanduser(str(path))))
    for component in reversed((path, *path.parents)):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise OSError(f"Refusing symbolic link in path: {component}")


def private_directory(path: Path) -> None:
    """Create missing directories owner-only; never change an existing directory's mode."""
    path = Path(path)
    reject_symlinks(path)
    if path.is_dir():
        return
    if path.exists():
        raise OSError(f"Not a directory: {path}")
    if path.parent != path:
        private_directory(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        reject_symlinks(path)
        if not path.is_dir():
            raise


def open_private(path: Path, *, append: bool = False):
    """Open a private new file, or append to an existing regular file without following links."""
    path = Path(path)
    reject_symlinks(path)
    if path.exists() and not stat.S_ISREG(path.lstat().st_mode):
        raise OSError(f"Not a regular file: {path}")
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    flags |= os.O_APPEND if append else os.O_EXCL
    descriptor = os.open(path, flags, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if append and os.name == "posix" and info.st_mode & 0o077:
            raise OSError(
                f"Insecure existing file permissions: {path}; inspect and repair manually"
            )
        return os.fdopen(descriptor, "a+b" if append else "w+b")
    except BaseException:
        os.close(descriptor)
        raise


def open_existing(path: Path):
    """Open an existing regular file for an intentional managed update."""
    reject_symlinks(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise OSError(f"Not a regular file: {path}")
    flags = (
        os.O_RDWR
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if os.name == "posix" and info.st_mode & 0o077:
            raise OSError(
                f"Insecure existing file permissions: {path}; inspect and repair manually"
            )
        return os.fdopen(descriptor, "r+b")
    except BaseException:
        os.close(descriptor)
        raise


def inspect_permissions(root: Path) -> dict:
    """Inspect modes and links without repairing them or following links."""
    issues = []
    roots = [root, *(root / name for name in (".zeroscope", "evidence", "results", "reports"))]

    def visit(path: Path, recursive: bool) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            issues.append({"path": str(path), "kind": "unreadable", "detail": str(exc)})
            return
        if stat.S_ISLNK(info.st_mode):
            issues.append({"path": str(path), "kind": "symbolic-link"})
            return
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            issues.append({"path": str(path), "kind": "special-file"})
            return
        if os.name == "posix" and info.st_mode & 0o077:
            issues.append(
                {
                    "path": str(path),
                    "kind": "insecure-mode",
                    "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                }
            )
        if recursive and stat.S_ISDIR(info.st_mode):
            try:
                for child in sorted(path.iterdir()):
                    visit(child, True)
            except OSError as exc:
                issues.append({"path": str(path), "kind": "unreadable", "detail": str(exc)})

    for index, path in enumerate(roots):
        visit(path, index != 0)
    status = "unverified" if os.name != "posix" else "issues" if issues else "no-issues-detected"
    return {"status": status, "issues": issues}
