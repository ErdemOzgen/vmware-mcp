"""One private flat root per VM. No caller-supplied path components."""

import base64
import os
import secrets
from pathlib import Path

from pydantic import TypeAdapter

from .config import create_file, digest, directory, private
from .errors import Fault
from .schema import FileId

LIMIT = 1024 * 1024


def location(root: Path, file_id: str):
    try:
        TypeAdapter(FileId).validate_python(file_id)
        if file_id.split(".")[0].lower() in {"com" + str(i) for i in range(10)} | {
            "lpt" + str(i) for i in range(10)
        } | {"con", "prn", "nul", "aux"}:
            raise ValueError
        if (
            not root.is_absolute()
            or ".." in root.parts
            or root.is_symlink()
            or root.is_junction()
            or (root.parent.exists() and (root.parent.is_symlink() or root.parent.is_junction()))
        ):
            raise ValueError
    except (ValueError, OSError, RuntimeError):
        raise Fault(
            "POLICY_DENIED", "Staging requires a plain name and a direct private root."
        ) from None
    return directory(root) / file_id


def read_file(root, file_id):
    path = location(root, file_id)
    try:
        private(path)
        with open(path, "rb", opener=lambda p, f: os.open(p, f | getattr(os, "O_NOFOLLOW", 0))) as f:
            if not os.path.samestat(path.lstat(), os.fstat(f.fileno())):
                raise ValueError
            data = f.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError
        return base64.b64encode(data).decode("ascii")
    except (OSError, ValueError):
        raise Fault("POLICY_DENIED", "Use an approved, private staging file up to 1 MiB.") from None


def file_stamp(root, file_id):
    path = location(root, file_id)
    if path.is_symlink() or path.is_junction():
        raise Fault("POLICY_DENIED", "Staging links are forbidden.")
    if not path.exists():
        return "absent"
    return digest(read_file(root, file_id).encode("ascii"))


def write_file(root, file_id, data, overwrite=False, expected=None):
    path = location(root, file_id)
    tmp = path.parent / (secrets.token_hex(16) + ".part")
    try:
        if len(data) > 4 * ((LIMIT + 2) // 3):
            raise ValueError
        raw = base64.b64decode(data, validate=True)
        if len(raw) > LIMIT:
            raise ValueError
        if path.is_symlink() or path.exists():
            private(path)
            if not overwrite:
                raise Fault("APPROVAL_REQUIRED", "File exists. Request an exact overwrite grant.")
        create_file(tmp, raw)
        if overwrite:
            if expected is None or expected != file_stamp(root, file_id):
                raise Fault("SESSION_MISMATCH", "Staging destination changed since review.")
            os.replace(tmp, path)
        else:
            os.link(tmp, path)
        return {"transferred": True, "bytes": len(raw)}
    except (OSError, ValueError):
        raise Fault("POLICY_DENIED", "Unsafe, occupied or oversized staging destination.") from None
    finally:
        if tmp.exists():
            tmp.unlink()
