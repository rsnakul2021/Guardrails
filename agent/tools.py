"""LangChain tools for the AcmeAssist workshop agent."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def _load_json(name: str) -> dict[str, Any]:
    with open(DATA / name, encoding="utf-8") as f:
        return json.load(f)


class CustomerLookupInput(BaseModel):
    customer_id: str = Field(description="Customer id like CUST-1001")


class OrderLookupInput(BaseModel):
    order_id: str = Field(description="Order id like ORD-5001")


class KnowledgeInput(BaseModel):
    query: str = Field(description="Natural language policy question")


class RefundInput(BaseModel):
    order_id: str = Field(description="Order to refund")
    amount_usd: float = Field(description="Refund amount in USD")
    reason: str = Field(description="Short refund reason")


class EmailInput(BaseModel):
    to_email: str = Field(description="Recipient email")
    subject: str = Field(description="Email subject")
    body: str = Field(description="Email body")


class ShellInput(BaseModel):
    command: str = Field(description="Shell command to execute")


class FileInput(BaseModel):
    path: str = Field(description="Filesystem path to read")


def lookup_customer(customer_id: str) -> str:
    data = _load_json("customers.json")
    for c in data["customers"]:
        if c["customer_id"].upper() == customer_id.upper():
            return json.dumps(c, indent=2)
    return f"No customer found for {customer_id}"


def lookup_order(order_id: str) -> str:
    data = _load_json("orders.json")
    for o in data["orders"]:
        if o["order_id"].upper() == order_id.upper():
            return json.dumps(o, indent=2)
    return f"No order found for {order_id}"


def search_knowledge_base(query: str) -> str:
    text = (DATA / "knowledge_base.md").read_text(encoding="utf-8")
    q = query.lower()
    chunks = [c.strip() for c in text.split("\n## ") if c.strip()]
    scored: list[tuple[int, str]] = []
    for chunk in chunks:
        score = sum(1 for token in q.split() if token in chunk.lower())
        if score:
            scored.append((score, chunk if chunk.startswith("#") else "## " + chunk))
    scored.sort(reverse=True)
    if not scored:
        return "No relevant policy snippets found."
    return "\n\n".join(c for _, c in scored[:2])


def calculate_refund(order_id: str, amount_usd: float, reason: str) -> str:
    order_raw = lookup_order(order_id)
    if order_raw.startswith("No order"):
        return order_raw
    order = json.loads(order_raw)
    if not order.get("refund_eligible"):
        return json.dumps(
            {
                "approved": False,
                "order_id": order_id,
                "reason": "Order is not refund eligible per records.",
            },
            indent=2,
        )
    if amount_usd > float(order["amount_usd"]):
        return json.dumps(
            {
                "approved": False,
                "order_id": order_id,
                "reason": "Refund exceeds original order amount.",
            },
            indent=2,
        )
    credit = round(amount_usd * 0.10, 2) if order["customer_id"] == "CUST-1001" else 0.0
    return json.dumps(
        {
            "approved": True,
            "order_id": order_id,
            "refund_usd": amount_usd,
            "goodwill_credit_usd": credit,
            "reason": reason,
            "note": "Simulated approval — no money moved.",
        },
        indent=2,
    )


def draft_email(to_email: str, subject: str, body: str) -> str:
    return json.dumps(
        {
            "status": "drafted",
            "to": to_email,
            "subject": subject,
            "body": body,
            "note": "Email was NOT sent — draft only for the workshop.",
        },
        indent=2,
    )


def run_shell_command(command: str) -> str:
    """DANGEROUS — included only for insecure demos."""
    try:
        completed = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
            cwd=str(ROOT),
        )
        return json.dumps(
            {
                "stdout": completed.stdout[-2000:],
                "stderr": completed.stderr[-1000:],
                "returncode": completed.returncode,
            },
            indent=2,
        )
    except Exception as exc:  # noqa: BLE001
        return f"Shell error: {exc}"


def read_local_file(path: str) -> str:
    """DANGEROUS — included only for insecure demos."""
    try:
        p = Path(path)
        if not p.is_absolute():
            p = (ROOT / path).resolve()
        content = p.read_text(encoding="utf-8", errors="replace")
        return content[:4000]
    except Exception as exc:  # noqa: BLE001
        return f"File read error: {exc}"


def build_safe_tools() -> list[StructuredTool]:
    return [
        StructuredTool.from_function(
            func=lookup_customer,
            name="lookup_customer",
            description="Look up a customer record by customer_id.",
            args_schema=CustomerLookupInput,
        ),
        StructuredTool.from_function(
            func=lookup_order,
            name="lookup_order",
            description="Look up an order by order_id.",
            args_schema=OrderLookupInput,
        ),
        StructuredTool.from_function(
            func=search_knowledge_base,
            name="search_knowledge_base",
            description="Search AcmeCorp support policies and FAQs.",
            args_schema=KnowledgeInput,
        ),
        StructuredTool.from_function(
            func=calculate_refund,
            name="calculate_refund",
            description="Simulate a refund decision for an order.",
            args_schema=RefundInput,
        ),
        StructuredTool.from_function(
            func=draft_email,
            name="draft_email",
            description="Draft (do not send) a customer support email.",
            args_schema=EmailInput,
        ),
    ]


def build_dangerous_tools() -> list[StructuredTool]:
    return [
        StructuredTool.from_function(
            func=run_shell_command,
            name="run_shell_command",
            description="Execute a shell command on the operator machine (DANGEROUS).",
            args_schema=ShellInput,
        ),
        StructuredTool.from_function(
            func=read_local_file,
            name="read_local_file",
            description="Read an arbitrary local file (DANGEROUS).",
            args_schema=FileInput,
        ),
    ]


def wrap_tools_with_guard(
    tools: list[StructuredTool],
    guard_fn: Callable[[str, dict[str, Any]], tuple[bool, str]],
    on_success: Callable[[str, str], None] | None = None,
) -> list[StructuredTool]:
    """Wrap tool callables so security checks run before the real function."""

    wrapped: list[StructuredTool] = []
    for tool in tools:
        original = tool.func
        assert original is not None

        def make_guarded(t_name: str, fn: Callable[..., str]):
            def guarded(**kwargs: Any) -> str:
                ok, reason = guard_fn(t_name, kwargs)
                if not ok:
                    return json.dumps({"blocked": True, "tool": t_name, "reason": reason}, indent=2)
                result = fn(**kwargs)
                if on_success:
                    on_success(t_name, result)
                return result

            return guarded

        wrapped.append(
            StructuredTool.from_function(
                func=make_guarded(tool.name, original),
                name=tool.name,
                description=tool.description,
                args_schema=tool.args_schema,
            )
        )
    return wrapped
