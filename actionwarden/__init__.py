"""ActionWarden: a security gateway between AI agents and their tools."""

from .approvals import (
    Approval,
    ApprovalRequest,
    CallbackApprover,
    QueueApprover,
    TerminalApprover,
    approve_all,
    deny_all,
)
from .audit import AuditLog, verify
from .gateway import CallResult, Decision, Gateway, ToolBlocked
from .policy import Policy, PolicyError

__version__ = "0.1.0"
__all__ = [
    "Approval",
    "ApprovalRequest",
    "AuditLog",
    "CallResult",
    "CallbackApprover",
    "Decision",
    "Gateway",
    "Policy",
    "PolicyError",
    "QueueApprover",
    "TerminalApprover",
    "ToolBlocked",
    "approve_all",
    "deny_all",
    "verify",
]
