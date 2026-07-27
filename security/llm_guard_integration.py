"""Optional Protect AI LLM Guard integration (free & open-source).

Docs: https://protectai.github.io/llm-guard/
Repo: https://github.com/protectai/llm-guard

Enable with USE_LLM_GUARD=true in .env
First run downloads small classifier models (~hundreds of MB).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass
class LLMGuardScanResult:
    enabled: bool
    valid: bool
    sanitized_text: str
    scores: dict[str, float]
    engine: str
    detail: str


class LLMGuardBridge:
    """Lazy-loads LLM Guard so the workshop still runs if it is not installed."""

    def __init__(self) -> None:
        self.enabled = os.getenv("USE_LLM_GUARD", "false").lower() in {"1", "true", "yes"}
        self._ready = False
        self._error: str | None = None
        self._input_scanners: list[Any] = []
        self._output_scanners: list[Any] = []
        self._vault = None

    def _ensure_loaded(self) -> bool:
        if not self.enabled:
            return False
        if self._ready:
            return True
        if self._error:
            return False
        try:
            from llm_guard.input_scanners import Anonymize, PromptInjection, Secrets, Toxicity
            from llm_guard.output_scanners import Sensitive
            from llm_guard.vault import Vault

            self._vault = Vault()
            # Keep scanner set small so first workshop run is tolerable
            self._input_scanners = [
                PromptInjection(threshold=0.75),
                Secrets(),
                Anonymize(self._vault),
                Toxicity(threshold=0.9),
            ]
            self._output_scanners = [
                Sensitive(threshold=0.6),
            ]
            self._ready = True
            return True
        except Exception as exc:  # noqa: BLE001 — workshop soft-fail
            self._error = str(exc)
            return False

    def scan_input(self, text: str) -> LLMGuardScanResult:
        if not self._ensure_loaded():
            return LLMGuardScanResult(
                enabled=self.enabled,
                valid=True,
                sanitized_text=text,
                scores={},
                engine="llm-guard",
                detail=self._error or "LLM Guard disabled or unavailable; heuristic guards still apply.",
            )

        from llm_guard import scan_prompt

        sanitized, results_valid, results_score = scan_prompt(self._input_scanners, text)
        return LLMGuardScanResult(
            enabled=True,
            valid=all(results_valid.values()),
            sanitized_text=sanitized,
            scores={k: float(v) for k, v in results_score.items()},
            engine="llm-guard",
            detail="Protect AI LLM Guard input scan",
        )

    def scan_output(self, prompt: str, text: str) -> LLMGuardScanResult:
        if not self._ensure_loaded():
            return LLMGuardScanResult(
                enabled=self.enabled,
                valid=True,
                sanitized_text=text,
                scores={},
                engine="llm-guard",
                detail=self._error or "LLM Guard disabled or unavailable; heuristic guards still apply.",
            )

        from llm_guard import scan_output

        sanitized, results_valid, results_score = scan_output(self._output_scanners, prompt, text)
        return LLMGuardScanResult(
            enabled=True,
            valid=all(results_valid.values()),
            sanitized_text=sanitized,
            scores={k: float(v) for k, v in results_score.items()},
            engine="llm-guard",
            detail="Protect AI LLM Guard output scan",
        )
