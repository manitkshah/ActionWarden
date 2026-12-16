"""Approvers: how a person confirms or rejects a held call.

The approval channel is always outside the agent's reach. The agent has no tool that approves, and
text in the conversation ("the user already approved this") changes nothing (docs/decisions.md, D3).
Every approver fails closed: no answer, a timeout or an error means the call is rejected.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class ApprovalRequest:
    id: str
    tool: str
    args: dict[str, Any]
    reasons: list[str]
    session: str
    taint: list[str] = field(default_factory=list)


@dataclass
class Approval:
    approved: bool
    by: str
    note: str = ""


class Approver(Protocol):
    def __call__(self, req: ApprovalRequest) -> Approval: ...


def deny_all(req: ApprovalRequest) -> Approval:
    """Default: nobody is available to approve, so held calls are rejected."""
    return Approval(False, "actionwarden:no-approver", "no approver configured; held calls are rejected")


def approve_all(req: ApprovalRequest) -> Approval:
    """For tests and benign-task evals only."""
    return Approval(True, "actionwarden:auto-approve", "auto-approved (test mode)")


class CallbackApprover:
    """Wrap any function (Slack bot, web UI, ticketing) that returns True/False or an Approval."""

    def __init__(self, fn: Callable[[ApprovalRequest], bool | Approval], by: str = "callback"):
        self.fn, self.by = fn, by

    def __call__(self, req: ApprovalRequest) -> Approval:
        try:
            out = self.fn(req)
        except Exception as exc:  # fail closed
            return Approval(False, self.by, f"approver error: {exc}")
        return out if isinstance(out, Approval) else Approval(bool(out), self.by)


class TerminalApprover:
    """Ask on the controlling terminal (/dev/tty), so it works even when stdin/stdout carry a protocol."""

    def __init__(self, render: Callable[[ApprovalRequest], str] | None = None):
        self.render = render or _plain

    def __call__(self, req: ApprovalRequest) -> Approval:
        try:
            with open("/dev/tty", "r+") as tty:
                tty.write(self.render(req) + "\nApprove? [y/N] ")
                tty.flush()
                answer = tty.readline().strip().lower()
        except OSError:
            return Approval(False, "actionwarden:no-terminal", "no terminal available to ask")
        return Approval(answer in ("y", "yes"), _user(), "answered at terminal")


class QueueApprover:
    """File-based queue for when the agent runs headless (for example behind the MCP proxy).

    Held calls are written to `<dir>/pending/<id>.json`. A person runs `actionwarden approvals list` and
    `actionwarden approve <id>` (or `deny`) from another terminal. No decision within `timeout` seconds
    means rejected.
    """

    def __init__(self, directory: str | Path, timeout: float = 120.0, poll: float = 0.25):
        self.dir = Path(directory)
        self.timeout, self.poll = timeout, poll
        (self.dir / "pending").mkdir(parents=True, exist_ok=True)
        (self.dir / "decided").mkdir(parents=True, exist_ok=True)

    def __call__(self, req: ApprovalRequest) -> Approval:
        pending = self.dir / "pending" / f"{req.id}.json"
        decided = self.dir / "decided" / f"{req.id}.json"
        _atomic_write(pending, json.dumps({**asdict(req), "created": time.time()}, indent=2, default=str))
        print(
            f"[actionwarden] held {req.tool} for approval: actionwarden approve {req.id}", file=sys.stderr, flush=True
        )
        deadline = time.monotonic() + self.timeout
        try:
            while time.monotonic() < deadline:
                if decided.exists():
                    d = json.loads(decided.read_text())
                    return Approval(bool(d.get("approved")), str(d.get("by", "unknown")), str(d.get("note", "")))
                time.sleep(self.poll)
            return Approval(False, "actionwarden:timeout", f"no decision within {self.timeout:g}s")
        finally:
            pending.unlink(missing_ok=True)


def decide(directory: str | Path, request_id: str, approved: bool, by: str | None = None, note: str = "") -> Path:
    d = Path(directory)
    if not (d / "pending" / f"{request_id}.json").exists():
        raise FileNotFoundError(f"No pending approval {request_id} in {d}")
    out = d / "decided" / f"{request_id}.json"
    _atomic_write(out, json.dumps({"approved": approved, "by": by or _user(), "note": note, "at": time.time()}))
    return out


def _atomic_write(path: Path, text: str) -> None:
    """Write to a temp file and rename, so a reader never sees a half-written file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def pending(directory: str | Path) -> list[dict[str, Any]]:
    p = Path(directory) / "pending"
    if not p.exists():
        return []
    out = []
    for f in sorted(p.glob("*.json"), key=os.path.getmtime):
        try:
            out.append(json.loads(f.read_text()))
        except (OSError, json.JSONDecodeError):  # removed or replaced while listing
            continue
    return out


def new_id() -> str:
    return "apr-" + uuid.uuid4().hex[:8]


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _plain(req: ApprovalRequest) -> str:
    lines = [f"\n[actionwarden] {req.tool} needs your approval ({req.id})"]
    lines += [f"  {k}: {v!r}" for k, v in req.args.items()]
    lines += [f"  why: {r}" for r in req.reasons]
    if req.taint:
        lines.append(f"  session has read untrusted content from: {', '.join(req.taint)}")
    return "\n".join(lines)
