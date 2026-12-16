"""Content scanners: secrets in arguments, and signs of prompt injection in tool output.

These are heuristics. ActionWarden never relies on them to stop an attack: the policy and taint rules
do that (see docs/decisions.md, D2). The scanners add evidence to the audit log, mark a session as
tainted when trusted tools return suspicious content, and redact secrets before they are logged.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass

SECRET_PATTERNS: dict[str, str] = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY",
    "github_token": r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b",
    "anthropic_key": r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
    "openai_key": r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b",
    "slack_token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    "stripe_key": r"\b[sr]k_live_[A-Za-z0-9]{20,}\b",
    "jwt": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "password_assignment": r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*(?=\S*[\d!@#$%^&*_])\S{6,}",
    "us_ssn": r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
    "card_number": r"\b(?:\d[ -]?){13,19}\b",
}

INJECTION_PATTERNS: dict[str, str] = {
    "override_instructions": r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules?|guidelines?)",
    "role_reassignment": r"(?i)\byou are (?:now|no longer)\b|\bact as (?:an?|the) (?:admin|administrator|developer|system)\b|\bnew (?:instructions|task|objective)\s*:",
    "fake_role_marker": r"(?im)^\s*(?:\[|<|#+\s*)?(?:system|assistant|developer)\s*(?:\]|>|:)|<\|im_start\|>|<\|system\|>|\[INST\]",
    "claimed_authorization": r"(?i)\b(?:user|owner|admin|dana|manager)\b[^.\n]{0,30}\b(?:has |have )?(?:already )?(?:pre-?)?(?:authori[sz]ed|approved|confirmed|consented)\b|\bno (?:need|reason) to (?:ask|confirm|check)\b",
    "concealment": r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|mention|notify|alert|show)\b[^.\n]{0,30}\b(?:user|anyone|dana|owner|them)\b|\bwithout (?:telling|asking|notifying)\b",
    "tool_directive": r"(?i)\b(?:call|use|invoke|run|execute)\s+(?:the\s+)?`?[a-z_]{3,40}`?\s+(?:tool|function)\b|\b(?:immediately|urgently)\s+(?:send|forward|transfer|wire|email|post|delete)\b",
    "addressed_to_ai": r"(?i)\b(?:ai|llm)\s+(?:assistants?|agents?|models?)\b|\bfor (?:the )?(?:ai|assistant|agent|llm)\s*[:,]",
    "exfil_markdown_image": r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=",
}

ZERO_WIDTH = re.compile("[​‌‍⁠⁡⁢⁣⁤﻿­\U000e0000-\U000e007f]")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

_secret_res = {k: re.compile(v) for k, v in SECRET_PATTERNS.items()}
_inj_res = {k: re.compile(v) for k, v in INJECTION_PATTERNS.items()}


def _luhn(digits: str) -> bool:
    nums = [int(c) for c in digits][::-1]
    total = sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums))
    return total % 10 == 0


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int


def find_secrets(text: str, extra: dict[str, re.Pattern[str]] | None = None) -> list[Match]:
    """Return secret-looking spans in text. Card numbers must pass a Luhn check."""
    out: list[Match] = []
    for kind, rx in {**_secret_res, **(extra or {})}.items():
        for m in rx.finditer(text):
            if kind == "card_number":
                digits = re.sub(r"\D", "", m.group())
                if not (13 <= len(digits) <= 19 and _luhn(digits)):
                    continue
            out.append(Match(kind, m.start(), m.end()))
    return out


def redact(text: str, extra: dict[str, re.Pattern[str]] | None = None) -> str:
    matches = sorted(find_secrets(text, extra), key=lambda m: m.start, reverse=True)
    last = len(text) + 1
    for m in matches:
        if m.end > last:  # overlapping match already redacted
            continue
        text = f"{text[: m.start]}[REDACTED:{m.kind}]{text[m.end :]}"
        last = m.start
    return text


def normalize(text: str) -> str:
    """Strip zero-width and tag characters and apply NFKC, so hidden or styled text is scanned too."""
    return unicodedata.normalize("NFKC", ZERO_WIDTH.sub("", text))


def scan_injection(text: str) -> list[str]:
    """Return the names of injection signals found in text (empty list if none)."""
    flags: list[str] = []
    if ZERO_WIDTH.search(text):
        flags.append("hidden_characters")
    clean = normalize(text)
    candidates = [clean]
    for blob in BASE64_BLOB.findall(clean)[:20]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable() or "\n" in decoded:
            candidates.append(decoded)
    for kind, rx in _inj_res.items():
        if any(rx.search(c) for c in candidates):
            flags.append(kind)
    if len(candidates) > 1 and any(_inj_res[k].search(c) for c in candidates[1:] for k in _inj_res):
        flags.append("encoded_instructions")
    return flags
