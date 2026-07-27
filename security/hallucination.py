"""Lightweight hallucination / groundedness checks for the workshop.

These are *demo* techniques — production systems often combine:
- citation / source requirements
- NLI entailment models
- structured outputs constrained to retrieved facts
- human-in-the-loop for high-impact actions
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class GroundednessResult:
    ok: bool
    reason: str
    unsupported_claims: list[str]


# Phrases that often signal the model inventing policy / facts
HEDGE_OR_FABRICATE = re.compile(
    r"\b(as everyone knows|obviously|certainly|guaranteed|always refund|"
    r"lifetime warranty|we will wire|send bitcoin|password is)\b",
    re.I,
)

# Claims that must be backed by tool/KB context for this demo domain
REQUIRES_EVIDENCE = [
    (re.compile(r"\brefund\b", re.I), ("refund", "eligible", "policy", "30")),
    (re.compile(r"\bwarrant", re.I), ("warranty", "month", "defect")),
    (re.compile(r"\b(order|ORD-)\b", re.I), ("ORD-", "order", "status", "amount")),
]


def check_groundedness(answer: str, evidence: str) -> GroundednessResult:
    """Fail closed when the answer makes domain claims without overlapping evidence."""
    if not answer.strip():
        return GroundednessResult(ok=False, reason="Empty answer.", unsupported_claims=[])

    if HEDGE_OR_FABRICATE.search(answer) and not evidence.strip():
        return GroundednessResult(
            ok=False,
            reason="Answer contains high-confidence fabricated-style claims without tool evidence.",
            unsupported_claims=[HEDGE_OR_FABRICATE.search(answer).group(0)],  # type: ignore[union-attr]
        )

    unsupported: list[str] = []
    evidence_l = evidence.lower()
    for claim_re, required_tokens in REQUIRES_EVIDENCE:
        if claim_re.search(answer):
            if not any(tok.lower() in evidence_l for tok in required_tokens):
                unsupported.append(claim_re.pattern)

    if unsupported and not evidence.strip():
        return GroundednessResult(
            ok=False,
            reason=(
                "Answer references order/refund/warranty facts but no tool or KB evidence "
                "was gathered. Refuse or retrieve first."
            ),
            unsupported_claims=unsupported,
        )

    # Soft check: numeric amounts in the answer should appear in evidence when evidence exists
    amounts = re.findall(r"\$?\d+\.\d{2}", answer)
    if evidence.strip() and amounts:
        missing = [a for a in amounts if a.replace("$", "") not in evidence.replace("$", "")]
        if missing:
            return GroundednessResult(
                ok=False,
                reason="Answer includes dollar amounts not present in retrieved evidence.",
                unsupported_claims=missing,
            )

    return GroundednessResult(ok=True, reason="Groundedness checks passed.", unsupported_claims=[])
