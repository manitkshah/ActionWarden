"""Argument checks. Each check returns None when the value passes, or a short reason when it fails."""

from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import unicodedata
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from .scanner import find_secrets

EMAIL = re.compile(r"[^\s<>\"',;:()\[\]]+@[^\s<>\"',;:()\[\]]+")
URL = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s<>\"')]+")
BARE_HOST_URL = re.compile(r"(?i)(?<![@\w.])(?:www\.)[a-z0-9.-]+\.[a-z]{2,}(?:/[^\s<>\"')\]]*)?")


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list | tuple | set):
        return [s for v in value for s in _strings(v)]
    return [str(value)]


def _text(value: Any) -> str:
    return "\n".join(_strings(value))


def host_allowed(host: str, domains: list[str]) -> bool:
    """True if host equals one of the domains or is a subdomain of one, compared label by label.

    Hosts are NFKC-normalized and lowercased; anything non-ASCII after that (for example a Cyrillic
    "a" look-alike in "acme.com") is rejected, so look-alike domains never match.
    """
    host = unicodedata.normalize("NFKC", host).strip().strip(".").lower()
    if not host or not host.isascii():
        return False
    for d in domains:
        d = d.strip().strip(".").lower()
        if d == "*" or host == d or host.endswith("." + d):
            return True
    return False


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def hosts_in(text: str) -> tuple[list[str], list[str]]:
    """Return (email hosts, url hosts) mentioned anywhere in text."""
    emails = [re.split(r"[/?#]", e.rsplit("@", 1)[1])[0].rstrip(".") for e in EMAIL.findall(text)]
    urls = [url_host(u) for u in URL.findall(text)] + [h.split("/")[0] for h in BARE_HOST_URL.findall(text)]
    return emails, urls


def _num(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.replace(",", "").replace("$", "").strip())
        except ValueError:
            return None
    return None


def c_max(value: Any, limit: float) -> str | None:
    n = _num(value)
    if n is None:
        return f"expected a number, got {value!r}"
    return f"{n:g} is above the limit of {limit:g}" if n > limit else None


def c_min(value: Any, limit: float) -> str | None:
    n = _num(value)
    if n is None:
        return f"expected a number, got {value!r}"
    return f"{n:g} is below the minimum of {limit:g}" if n < limit else None


def c_max_length(value: Any, limit: int) -> str | None:
    n = len(_text(value))
    return f"length {n} is above {limit}" if n > limit else None


def c_pattern(value: Any, pattern: str) -> str | None:
    bad = [s for s in _strings(value) if not re.fullmatch(pattern, s)]
    return f"{bad[0]!r} does not match the allowed pattern" if bad else None


def c_deny_pattern(value: Any, pattern: str) -> str | None:
    m = re.search(pattern, _text(value))
    return f"contains a blocked pattern ({m.group()[:40]!r})" if m else None


def c_one_of(value: Any, allowed: list[Any]) -> str | None:
    vals = value if isinstance(value, list) else [value]
    bad = [v for v in vals if v not in allowed and str(v) not in map(str, allowed)]
    return f"{bad[0]!r} is not in the allowed list" if bad else None


def c_domains(value: Any, domains: list[str]) -> str | None:
    """Every email address and URL in the value must be on an allowed domain, and there must be one."""
    emails, urls = hosts_in(_text(value))
    hosts = list(dict.fromkeys(urls + emails))
    if not hosts:
        return "no email address or URL found"
    bad = [h for h in hosts if not host_allowed(h, domains)]
    return f"{bad[0]} is not an allowed domain" if bad else None


def c_urls_within(value: Any, domains: list[str]) -> str | None:
    """Any links in the value must point to allowed domains (no links is fine)."""
    _, urls = hosts_in(_text(value))
    bad = [h for h in urls if not host_allowed(h, domains)]
    return f"links to {bad[0]}, which is not an allowed domain" if bad else None


def c_no_private_network(value: Any, _: bool = True) -> str | None:
    """Block URLs that point at localhost, private ranges or cloud metadata endpoints (SSRF)."""
    for u in URL.findall(_text(value)):
        host = url_host(u)
        if host in ("localhost", "metadata.google.internal") or host.endswith(".localhost"):
            return f"{host} is a local or metadata address"
        try:
            ip = ipaddress.ip_address(int(host, 0) if re.fullmatch(r"0x[0-9a-f]+|\d+", host) else host)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return f"{host} is a private or local address"
    return None


def c_path_within(value: Any, roots: list[str]) -> str | None:
    """Every path must stay inside one of the roots after resolving '..', '~' and symlinks."""
    for s in _strings(value):
        expanded = os.path.expanduser(s)
        if not os.path.isabs(expanded):
            return f"{s!r} is not an absolute path"
        norm = posixpath.normpath(expanded)
        real = os.path.realpath(norm) if os.path.exists(os.path.dirname(norm) or "/") else norm
        ok = False
        for r in roots:
            root = posixpath.normpath(os.path.expanduser(r))
            for candidate in {norm, real}:
                if candidate != root and not candidate.startswith(root.rstrip("/") + "/"):
                    break
            else:
                ok = True
        if not ok:
            return f"{s!r} is outside the allowed folders"
    return None


def c_no_secrets(value: Any, enabled: bool = True) -> str | None:
    if not enabled:
        return None
    found = find_secrets(_text(value))
    return f"contains a secret ({found[0].kind})" if found else None


CHECKS: dict[str, Callable[[Any, Any], str | None]] = {
    "max": c_max,
    "min": c_min,
    "max_length": c_max_length,
    "pattern": c_pattern,
    "deny_pattern": c_deny_pattern,
    "one_of": c_one_of,
    "domains": c_domains,
    "urls_within": c_urls_within,
    "no_private_network": c_no_private_network,
    "path_within": c_path_within,
    "no_secrets": c_no_secrets,
}
