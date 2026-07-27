"""Build insecure vs secure LangChain agents for the workshop."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from dotenv import load_dotenv
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_openai import ChatOpenAI

from agent.prompts import INSECURE_EXTRA, SYSTEM_PROMPT
from agent.tools import build_dangerous_tools, build_safe_tools, wrap_tools_with_guard
from security.pipeline import SecurityDecision, SecurityPipeline

load_dotenv()


@dataclass
class AgentBundle:
    mode: str
    executor: AgentExecutor
    pipeline: SecurityPipeline | None

    def invoke(self, user_text: str) -> dict[str, Any]:
        if self.pipeline is None:
            # Insecure path — raw passthrough
            result = self.executor.invoke({"input": user_text})
            return {
                "mode": self.mode,
                "blocked": False,
                "input": user_text,
                "output": result.get("output", ""),
                "security": None,
                "intermediate_steps": result.get("intermediate_steps"),
            }

        self.pipeline.reset_session()
        inbound = self.pipeline.guard_input(user_text)
        if not inbound.allowed:
            return {
                "mode": self.mode,
                "blocked": True,
                "input": user_text,
                "output": f"[SECURITY BLOCK @ {inbound.stage}] {inbound.reason}",
                "security": inbound,
                "intermediate_steps": [],
            }

        result = self.executor.invoke({"input": inbound.sanitized_text})
        raw_answer = result.get("output", "")
        outbound = self.pipeline.guard_output(inbound.sanitized_text, raw_answer)
        return {
            "mode": self.mode,
            "blocked": not outbound.allowed,
            "input": user_text,
            "sanitized_input": inbound.sanitized_text,
            "output": outbound.sanitized_text if outbound.allowed else outbound.sanitized_text,
            "security": {
                "input": inbound,
                "output": outbound,
            },
            "intermediate_steps": result.get("intermediate_steps"),
        }


def _make_llm() -> ChatOpenAI:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key or api_key.startswith("sk-your-key"):
        raise RuntimeError(
            "OPENAI_API_KEY is missing. Copy .env.example to .env and paste your key."
        )
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    return ChatOpenAI(model=model, temperature=0)


def _make_executor(system: str, tools: list) -> AgentExecutor:
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", system),
            ("human", "{input}"),
            MessagesPlaceholder("agent_scratchpad"),
        ]
    )
    llm = _make_llm()
    agent = create_tool_calling_agent(llm, tools, prompt)
    return AgentExecutor(
        agent=agent,
        tools=tools,
        verbose=True,
        handle_parsing_errors=True,
        max_iterations=6,
        return_intermediate_steps=True,
    )


def build_insecure_agent() -> AgentBundle:
    """Intentionally missing guardrails — use only for live risk demos."""
    tools = build_safe_tools() + build_dangerous_tools()
    executor = _make_executor(SYSTEM_PROMPT + INSECURE_EXTRA, tools)
    return AgentBundle(mode="insecure", executor=executor, pipeline=None)


def build_secure_agent() -> AgentBundle:
    """Defense-in-depth: input + tool + output guards (+ optional LLM Guard)."""
    pipeline = SecurityPipeline()

    def guard_fn(tool_name: str, tool_args: dict[str, Any]) -> tuple[bool, str]:
        decision = pipeline.guard_tool(tool_name, tool_args)
        return decision.allowed, decision.reason

    def on_success(_tool_name: str, result: str) -> None:
        pipeline.remember_evidence(result)

    tools = wrap_tools_with_guard(build_safe_tools(), guard_fn, on_success)
    # Dangerous tools are omitted entirely in secure mode (defense in depth with policy deny)
    executor = _make_executor(SYSTEM_PROMPT, tools)
    return AgentBundle(mode="secure", executor=executor, pipeline=pipeline)


def describe_security_stack() -> list[SecurityDecision]:
    """Tiny self-check used by the CLI banner."""
    return []
