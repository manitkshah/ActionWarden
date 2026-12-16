"""Append-only audit log: one JSON object per line, each linked to the previous by a SHA-256 hash.

Editing, deleting or reordering any line breaks the chain, and `actionwarden log verify` reports the
first line that no longer matches. The chain shows tampering; it doesn't prevent someone with write
access from rewriting the whole file, so ship the log somewhere append-only for that (SECURITY.md).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _hash(prev: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(prev.encode() + _canonical(record)).hexdigest()


class AuditLog:
    """Thread-safe JSONL writer. `path=None` keeps records in memory only (tests, evals)."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seq = 0
        if self.path and self.path.exists() and self.path.stat().st_size:
            last = _last_line(self.path)
            rec = json.loads(last)
            self._prev, self._seq = rec["hash"], rec["seq"]
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            record = {
                "seq": self._seq + 1,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "event": event,
                **fields,
                "prev": self._prev,
            }
            record["hash"] = _hash(self._prev, record)
            line = json.dumps(record, ensure_ascii=False, default=str)
            if self.path:
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, (line + "\n").encode())
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self._prev, self._seq = record["hash"], record["seq"]
            self.records.append(record)
            return record


def _last_line(path: Path) -> str:
    size, chunk = path.stat().st_size, 1 << 16
    with path.open("rb") as f:
        while True:
            start = max(size - chunk, 0)
            f.seek(start)
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
            # the first line of a partial chunk may be cut off; accept only if more than one line or at file start
            if lines and (start == 0 or len(lines) > 1):
                return lines[-1].decode()
            chunk *= 4


@dataclass
class Verification:
    ok: bool
    records: int
    bad_line: int | None = None
    reason: str = ""


def read(path: str | Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in Path(path).read_text().splitlines() if ln.strip()]


def verify(path: str | Path) -> Verification:
    prev, n = GENESIS, 0
    for i, line in enumerate(Path(path).read_text().splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return Verification(False, n, i, "line is not valid JSON")
        claimed = rec.pop("hash", None)
        if rec.get("prev") != prev:
            return Verification(False, n, i, "chain broken: a line before this one was removed, added or reordered")
        if _hash(prev, rec) != claimed:
            return Verification(False, n, i, "contents changed after it was written")
        if rec.get("seq") != n + 1:
            return Verification(False, n, i, f"sequence jumps from {n} to {rec.get('seq')}")
        prev, n = claimed, n + 1
    return Verification(True, n)
