from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def canonical(data: Any) -> bytes:
    """The evidence and entitlement wire representation, independent of locale."""
    return json.dumps(
        data, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def strict_json(data: bytes | str) -> Any:
    def object_of(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON property")
            result[key] = value
        return result

    def reject(_):
        raise ValueError("non-finite JSON number")

    if isinstance(data, bytes):
        data = data.decode("utf-8")
    return json.loads(data, object_pairs_hook=object_of, parse_constant=reject)


def instant(value: str) -> datetime:
    require(
        isinstance(value, str)
        and bool(
            re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
                value,
                re.ASCII,
            )
        ),
        "expected an ISO timestamp with timezone",
    )
    return datetime.fromisoformat(value).astimezone(UTC)


def utc(ts: datetime) -> str:
    require(ts.tzinfo is not None, "naive timestamp")
    return ts.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def regular(path: Path, maximum: int) -> bytes:
    """Bound reads and refuse final-component links, devices and FIFOs."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    require(not path.is_symlink(), "symlink input refused")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "regular file required")
        require(before.st_size <= maximum, "input exceeds size limit")
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require(
            len(data) == before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns,
            "file changed during read",
        )
        return data


def atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), "symlink output refused")
    if path.exists():
        require(path.is_file() and path.stat().st_nlink == 1, "unsafe destination")
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
