"""Policy: which tools an agent may call, with what arguments, how often, and when a person must confirm.

A policy is a YAML file. It is validated completely when loaded; a policy with a typo fails to load
instead of silently allowing something (docs/decisions.md, D4).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .checks import CHECKS

VERDICTS = ("allow", "confirm", "deny")
RATE = re.compile(r"^\s*(\d+)\s*/\s*(second|minute|hour|day)s?\s*$")
WINDOW = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}
BUILTIN = Path(__file__).parent / "policies"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Check:
    kind: str
    param: Any
    on_fail: str = "deny"  # deny | confirm
    message: str | None = None

    def run(self, value: Any) -> str | None:
        return CHECKS[self.kind](value, self.param)


@dataclass(frozen=True)
class ToolRule:
    name: str
    allow: bool = True
    confirm: bool = False
    trust: str = "trusted"  # trusted | untrusted (output taints the session)
    sensitive: bool = False
    when_tainted: str = "allow"  # allow | confirm | deny
    taint_exempt_if: dict[str, tuple[Check, ...]] = field(default_factory=dict)
    rate: tuple[int, int] | None = None  # (calls, seconds)
    args: dict[str, tuple[Check, ...]] = field(default_factory=dict)
    extra_args: str = "deny"  # allow | deny, applies when `args` is declared
    description: str = ""


@dataclass(frozen=True)
class Policy:
    name: str
    default: str = "deny"
    tools: dict[str, ToolRule] = field(default_factory=dict)
    max_calls: int | None = None
    max_repeats: int | None = None
    scanner: bool = True
    on_injection: str = "taint"  # taint | withhold
    secrets_in_sensitive_args: str = "deny"  # deny | confirm | allow
    log_outputs: str = "preview"  # preview | hash | full
    source: str = ""

    # --- lookup -------------------------------------------------------------------------------
    def rule(self, tool: str) -> ToolRule | None:
        if tool in self.tools:
            return self.tools[tool]
        for pattern, rule in self.tools.items():
            if any(ch in pattern for ch in "*?[") and fnmatch.fnmatchcase(tool, pattern):
                return rule
        return None

    def visible(self, tool: str) -> bool:
        """Whether an agent should even see this tool (MCP tools/list filtering)."""
        r = self.rule(tool)
        return r.allow if r else self.default != "deny"

    # --- loading ------------------------------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> Policy:
        p = Path(path)
        if not p.exists() and (BUILTIN / f"{path}.yaml").exists():
            p = BUILTIN / f"{path}.yaml"
        if not p.exists():
            raise PolicyError(f"Policy not found: {path}. Built-in policies: {', '.join(builtin_names())}")
        try:
            data = yaml.safe_load(p.read_text())
        except yaml.YAMLError as exc:
            raise PolicyError(f"{p}: invalid YAML: {exc}") from exc
        return cls.from_dict(data, source=str(p))

    @classmethod
    def from_dict(cls, data: Any, source: str = "<dict>") -> Policy:
        if not isinstance(data, dict):
            raise PolicyError(f"{source}: policy must be a mapping")
        _keys(data, {"version", "name", "default", "session", "scanner", "secrets", "logging", "tools"}, source)
        if data.get("version", 1) != 1:
            raise PolicyError(f"{source}: unsupported policy version {data.get('version')}")
        default = data.get("default", "deny")
        _one_of(default, VERDICTS, f"{source}: default")
        session = data.get("session") or {}
        _keys(session, {"max_calls", "max_repeats"}, f"{source}: session")
        scanner = data.get("scanner") or {}
        _keys(scanner, {"enabled", "on_injection"}, f"{source}: scanner")
        _one_of(scanner.get("on_injection", "taint"), ("taint", "withhold"), f"{source}: scanner.on_injection")
        secrets = data.get("secrets") or {}
        _keys(secrets, {"in_sensitive_args"}, f"{source}: secrets")
        _one_of(secrets.get("in_sensitive_args", "deny"), VERDICTS, f"{source}: secrets.in_sensitive_args")
        logging = data.get("logging") or {}
        _keys(logging, {"outputs"}, f"{source}: logging")
        _one_of(logging.get("outputs", "preview"), ("preview", "hash", "full"), f"{source}: logging.outputs")
        tools = data.get("tools") or {}
        if not isinstance(tools, dict):
            raise PolicyError(f"{source}: tools must be a mapping of tool name to rule")
        return cls(
            name=str(data.get("name", Path(source).stem)),
            default=default,
            tools={n: _tool(n, {} if r is None else r, f"{source}: tools.{n}") for n, r in tools.items()},
            max_calls=_int(session.get("max_calls"), f"{source}: session.max_calls"),
            max_repeats=_int(session.get("max_repeats"), f"{source}: session.max_repeats"),
            scanner=bool(scanner.get("enabled", True)),
            on_injection=scanner.get("on_injection", "taint"),
            secrets_in_sensitive_args=secrets.get("in_sensitive_args", "deny"),
            log_outputs=logging.get("outputs", "preview"),
            source=source,
        )


def builtin_names() -> list[str]:
    return sorted(p.stem for p in BUILTIN.glob("*.yaml"))


def _keys(d: Any, allowed: set[str], where: str) -> None:
    if not isinstance(d, dict):
        raise PolicyError(f"{where}: expected a mapping")
    unknown = set(d) - allowed
    if unknown:
        raise PolicyError(
            f"{where}: unknown key(s) {', '.join(sorted(unknown))}. Allowed: {', '.join(sorted(allowed))}"
        )


def _one_of(v: Any, options: tuple[str, ...], where: str) -> None:
    if v not in options:
        raise PolicyError(f"{where}: must be one of {', '.join(options)}, got {v!r}")


def _int(v: Any, where: str) -> int | None:
    if v is None:
        return None
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        raise PolicyError(f"{where}: must be a positive integer")
    return v


def _checks(spec: Any, where: str) -> tuple[Check, ...]:
    if spec is None or spec == [] or spec == {}:
        return ()  # argument allowed, no checks
    items = spec if isinstance(spec, list) else [spec]
    out: list[Check] = []
    for i, item in enumerate(items):
        w = f"{where}[{i}]" if isinstance(spec, list) else where
        if not isinstance(item, dict):
            raise PolicyError(f"{w}: each check must be a mapping like {{max: 500}}")
        on_fail = item.get("on_fail", "deny")
        _one_of(on_fail, ("deny", "confirm"), f"{w}.on_fail")
        kinds = [k for k in item if k not in ("on_fail", "message")]
        if not kinds:
            raise PolicyError(f"{w}: no check given. Checks: {', '.join(CHECKS)}")
        for k in kinds:
            if k not in CHECKS:
                raise PolicyError(f"{w}: unknown check {k!r}. Checks: {', '.join(CHECKS)}")
            param = item[k]
            if k in ("domains", "urls_within", "path_within", "one_of") and not isinstance(param, list):
                param = [param]
            if k in ("pattern", "deny_pattern"):
                try:
                    re.compile(param)
                except re.error as exc:
                    raise PolicyError(f"{w}.{k}: invalid regex: {exc}") from exc
            out.append(Check(k, param, on_fail, item.get("message")))
    return tuple(out)


def _tool(name: str, r: Any, where: str) -> ToolRule:
    if r is True:
        r = {}
    elif r is False:  # `tool: false` means disabled
        r = {"allow": False}
    _keys(
        r,
        {
            "allow",
            "confirm",
            "trust",
            "sensitive",
            "when_tainted",
            "taint_exempt_if",
            "rate",
            "args",
            "extra_args",
            "description",
        },
        where,
    )
    trust = r.get("trust", "trusted")
    _one_of(trust, ("trusted", "untrusted"), f"{where}.trust")
    confirm = r.get("confirm", "never")
    _one_of(confirm, ("always", "never"), f"{where}.confirm")
    sensitive = bool(r.get("sensitive", False))
    when_tainted = r.get("when_tainted", "confirm" if sensitive else "allow")
    _one_of(when_tainted, VERDICTS, f"{where}.when_tainted")
    extra = r.get("extra_args", "deny")
    _one_of(extra, ("allow", "deny"), f"{where}.extra_args")
    rate = None
    if r.get("rate") is not None:
        m = RATE.match(str(r["rate"]))
        if not m:
            raise PolicyError(f"{where}.rate: use a form like '10/minute' or '100/day'")
        rate = (int(m.group(1)), WINDOW[m.group(2)])
    args = r.get("args") or {}
    exempt = r.get("taint_exempt_if") or {}
    for label, d in (("args", args), ("taint_exempt_if", exempt)):
        if not isinstance(d, dict):
            raise PolicyError(f"{where}.{label}: must be a mapping of argument name to checks")
    return ToolRule(
        name=name,
        allow=bool(r.get("allow", True)),
        confirm=confirm == "always",
        trust=trust,
        sensitive=sensitive,
        when_tainted=when_tainted,
        taint_exempt_if={a: _checks(c, f"{where}.taint_exempt_if.{a}") for a, c in exempt.items()},
        rate=rate,
        args={a: _checks(c, f"{where}.args.{a}") for a, c in args.items()},
        extra_args=extra,
        description=str(r.get("description", "")),
    )
