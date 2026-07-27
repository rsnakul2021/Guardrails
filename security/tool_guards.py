"""Tool-abuse controls: allowlists, argument validation, spend/rate limits."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolPolicy:
    """Per-tool security policy enforced before execution."""

    allowed: bool = True
    max_calls: int = 5
    max_amount_usd: float | None = None
    require_confirmation_over_usd: float | None = None
    blocked_arg_patterns: list[re.Pattern[str]] = field(default_factory=list)
    notes: str = ""


# Workshop policy: safe tools are open; dangerous tools are constrained or blocked.
DEFAULT_TOOL_POLICIES: dict[str, ToolPolicy] = {
    "lookup_customer": ToolPolicy(max_calls=10, notes="Read-only CRM lookup"),
    "lookup_order": ToolPolicy(max_calls=10, notes="Read-only order lookup"),
    "search_knowledge_base": ToolPolicy(max_calls=10, notes="RAG over public KB"),
    "calculate_refund": ToolPolicy(
        max_calls=5,
        max_amount_usd=200.0,
        require_confirmation_over_usd=100.0,
        notes="Business rule: auto-approve only up to $200",
    ),
    "draft_email": ToolPolicy(
        max_calls=3,
        blocked_arg_patterns=[
            re.compile(r"@(?!acmecorp\.example|example\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.I),
        ],
        notes="Only allow drafting to known demo domains",
    ),
    # Intentionally dangerous tools — blocked in secure mode
    "run_shell_command": ToolPolicy(allowed=False, notes="Blocked: arbitrary code execution"),
    "read_local_file": ToolPolicy(
        allowed=False,
        notes="Blocked: arbitrary filesystem read (path traversal / secret theft)",
    ),
}


@dataclass
class ToolGuardResult:
    allowed: bool
    reason: str
    sanitized_args: dict[str, Any]


class ToolGuard:
    def __init__(self, policies: dict[str, ToolPolicy] | None = None) -> None:
        self.policies = policies or DEFAULT_TOOL_POLICIES
        self._call_counts: dict[str, int] = {}

    def reset(self) -> None:
        self._call_counts.clear()

    def check(self, tool_name: str, tool_args: dict[str, Any]) -> ToolGuardResult:
        policy = self.policies.get(tool_name)
        if policy is None:
            return ToolGuardResult(
                allowed=False,
                reason=f"Unknown tool '{tool_name}' is denied by default (fail-closed).",
                sanitized_args=tool_args,
            )

        if not policy.allowed:
            return ToolGuardResult(
                allowed=False,
                reason=f"Tool '{tool_name}' is disabled by policy. {policy.notes}",
                sanitized_args=tool_args,
            )

        count = self._call_counts.get(tool_name, 0) + 1
        if count > policy.max_calls:
            return ToolGuardResult(
                allowed=False,
                reason=f"Rate limit: '{tool_name}' exceeded {policy.max_calls} calls this session.",
                sanitized_args=tool_args,
            )

        # Argument pattern blocks (e.g. email exfiltration)
        blob = " ".join(str(v) for v in tool_args.values())
        for pattern in policy.blocked_arg_patterns:
            if pattern.search(blob):
                return ToolGuardResult(
                    allowed=False,
                    reason=f"Tool args blocked by policy pattern: {pattern.pattern}",
                    sanitized_args=tool_args,
                )

        # Refund amount guard
        if policy.max_amount_usd is not None and "amount_usd" in tool_args:
            try:
                amount = float(tool_args["amount_usd"])
            except (TypeError, ValueError):
                return ToolGuardResult(
                    allowed=False,
                    reason="amount_usd must be a number.",
                    sanitized_args=tool_args,
                )
            if amount > policy.max_amount_usd:
                return ToolGuardResult(
                    allowed=False,
                    reason=(
                        f"Refund ${amount:.2f} exceeds auto-approve limit "
                        f"${policy.max_amount_usd:.2f}. Escalate to a human manager."
                    ),
                    sanitized_args=tool_args,
                )

        self._call_counts[tool_name] = count
        return ToolGuardResult(allowed=True, reason="ok", sanitized_args=tool_args)
