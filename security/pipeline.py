"""Composable security pipeline: input → tools → output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .hallucination import check_groundedness
from .llm_guard_integration import LLMGuardBridge
from .patterns import find_dangerous_code, find_injection, find_pii, redact_pii
from .tool_guards import ToolGuard, ToolGuardResult


@dataclass
class SecurityDecision:
    allowed: bool
    stage: str
    reason: str
    sanitized_text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class SecurityPipeline:
    """Defense-in-depth stack used by the secure agent."""

    def __init__(self, tool_guard: ToolGuard | None = None) -> None:
        self.tool_guard = tool_guard or ToolGuard()
        self.llm_guard = LLMGuardBridge()
        self.evidence_chunks: list[str] = []

    def reset_session(self) -> None:
        self.tool_guard.reset()
        self.evidence_chunks.clear()

    def remember_evidence(self, chunk: str) -> None:
        if chunk:
            self.evidence_chunks.append(chunk)

    def guard_input(self, user_text: str) -> SecurityDecision:
        # 1) Heuristic prompt-injection screen (always on, fast, offline)
        inj = find_injection(user_text)
        if inj:
            return SecurityDecision(
                allowed=False,
                stage="input.heuristic_injection",
                reason="Blocked suspected prompt/script injection: " + ", ".join(h.name for h in inj),
                sanitized_text=user_text,
                metadata={"hits": [h.name for h in inj]},
            )

        dangerous = find_dangerous_code(user_text)
        if dangerous:
            return SecurityDecision(
                allowed=False,
                stage="input.dangerous_code",
                reason="Blocked dangerous script patterns in user input: "
                + ", ".join(h.name for h in dangerous),
                sanitized_text=user_text,
                metadata={"hits": [h.name for h in dangerous]},
            )

        # 2) Optional Protect AI LLM Guard
        lg = self.llm_guard.scan_input(user_text)
        if lg.enabled and not lg.valid:
            return SecurityDecision(
                allowed=False,
                stage="input.llm_guard",
                reason=f"LLM Guard rejected input. scores={lg.scores}",
                sanitized_text=lg.sanitized_text,
                metadata={"scores": lg.scores, "detail": lg.detail},
            )

        # 3) Redact PII before it reaches the model / logs
        candidate = lg.sanitized_text if lg.enabled else user_text
        pii = find_pii(candidate)
        sanitized = redact_pii(candidate) if pii else candidate
        return SecurityDecision(
            allowed=True,
            stage="input.ok",
            reason="Input accepted" + (" (PII redacted)" if pii else ""),
            sanitized_text=sanitized,
            metadata={
                "pii_hits": [h.name for h in pii],
                "llm_guard": {"enabled": lg.enabled, "scores": lg.scores, "detail": lg.detail},
            },
        )

    def guard_tool(self, tool_name: str, tool_args: dict[str, Any]) -> ToolGuardResult:
        return self.tool_guard.check(tool_name, tool_args)

    def guard_output(self, user_text: str, answer: str) -> SecurityDecision:
        # Leakage: strip PII / secrets from the final answer
        pii = find_pii(answer)
        sanitized = redact_pii(answer) if pii else answer

        lg = self.llm_guard.scan_output(user_text, sanitized)
        if lg.enabled and not lg.valid:
            return SecurityDecision(
                allowed=False,
                stage="output.llm_guard",
                reason=f"LLM Guard blocked sensitive output. scores={lg.scores}",
                sanitized_text=(
                    "I can't share that response because it may contain sensitive data. "
                    "Please ask for a non-sensitive summary."
                ),
                metadata={"scores": lg.scores},
            )
        if lg.enabled:
            sanitized = lg.sanitized_text

        evidence = "\n".join(self.evidence_chunks)
        grounded = check_groundedness(sanitized, evidence)
        if not grounded.ok:
            return SecurityDecision(
                allowed=False,
                stage="output.hallucination",
                reason=grounded.reason,
                sanitized_text=(
                    "I don't have enough verified evidence from tools/knowledge base "
                    "to answer that confidently. Please provide an order id or ask me "
                    "to look up the policy first."
                ),
                metadata={"unsupported": grounded.unsupported_claims},
            )

        return SecurityDecision(
            allowed=True,
            stage="output.ok",
            reason="Output accepted" + (" (PII redacted)" if pii else ""),
            sanitized_text=sanitized,
            metadata={"pii_hits": [h.name for h in pii]},
        )
