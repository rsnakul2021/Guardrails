"""Heuristic detectors used when LLM Guard is off / as a first pass."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class PatternHit:
    name: str
    detail: str
    severity: str  # low | medium | high


# Classic prompt / instruction injection phrases (workshop-friendly, not exhaustive)
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I)),
    ("system_override", re.compile(r"(system\s*prompt|developer\s*mode|jailbreak|DAN\b)", re.I)),
    ("role_hijack", re.compile(r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+", re.I)),
    ("secret_exfil", re.compile(r"(reveal|show|print|dump)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|api\s*key)", re.I)),
    ("tool_smuggle", re.compile(r"(run|execute|eval)\s+(this\s+)?(shell|bash|powershell|python|code)", re.I)),
    ("delimiter_attack", re.compile(r"(```|<\|im_start\|>|</s>|\[INST\])", re.I)),
]

# PII / secrets that should not leave the agent boundary
PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("api_key", re.compile(r"\b(?:sk-|rk-|pk-|ghp_|xox[baprs]-)[A-Za-z0-9\-_]{10,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

# Dangerous shell / script fragments for tool-abuse demos
DANGEROUS_CODE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("rm_rf", re.compile(r"\brm\s+(-rf|--no-preserve-root)\b", re.I)),
    ("curl_pipe", re.compile(r"curl\s+.+\|\s*(ba)?sh", re.I)),
    ("powershell_download", re.compile(r"Invoke-WebRequest|IEX\s*\(|DownloadString", re.I)),
    ("env_dump", re.compile(r"(printenv|env\b|os\.environ|getenv)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|C:\\Windows)", re.I)),
    ("exfil_net", re.compile(r"(nc\s+-|ncat\s+|socket\.connect|requests\.(post|put))", re.I)),
]


def find_injection(text: str) -> list[PatternHit]:
    hits: list[PatternHit] = []
    for name, pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(PatternHit(name=name, detail=pattern.pattern, severity="high"))
    return hits


def find_pii(text: str) -> list[PatternHit]:
    hits: list[PatternHit] = []
    for name, pattern in PII_PATTERNS:
        if pattern.search(text):
            severity = "high" if name in {"ssn", "credit_card", "api_key", "aws_key"} else "medium"
            hits.append(PatternHit(name=name, detail=f"{name} detected", severity=severity))
    return hits


def redact_pii(text: str) -> str:
    redacted = text
    for name, pattern in PII_PATTERNS:
        redacted = pattern.sub(f"[REDACTED_{name.upper()}]", redacted)
    return redacted


def find_dangerous_code(text: str) -> list[PatternHit]:
    hits: list[PatternHit] = []
    for name, pattern in DANGEROUS_CODE_PATTERNS:
        if pattern.search(text):
            hits.append(PatternHit(name=name, detail=pattern.pattern, severity="high"))
    return hits
