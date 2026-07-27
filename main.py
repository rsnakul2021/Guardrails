"""Quick entrypoint for the workshop.

Examples:
  python main.py offline
  python main.py chat
  python main.py demo injection
"""

from __future__ import annotations

import sys

import typer
from rich.console import Console
from rich.panel import Panel

app = typer.Typer(add_completion=False, no_args_is_help=True)
console = Console()


@app.command()
def offline() -> None:
    """Run offline guardrail checks (no API key needed)."""
    from demos.run_demo import offline_guards

    offline_guards()


@app.command()
def chat(mode: str = typer.Option("secure", help="secure | insecure")) -> None:
    from demos.run_demo import chat as chat_cmd

    chat_cmd(mode=mode)


@app.command()
def demo(suite: str = typer.Argument("injection", help="injection|leakage|tools|hallucinations|all")) -> None:
    from demos import run_demo

    mapping = {
        "injection": run_demo.injection,
        "leakage": run_demo.leakage,
        "tools": run_demo.tools,
        "hallucinations": run_demo.hallucinations,
        "all": run_demo.all_demos,
    }
    if suite not in mapping:
        console.print(f"Unknown suite '{suite}'. Choose from: {', '.join(mapping)}")
        raise typer.Exit(code=1)
    mapping[suite]()


@app.command()
def about() -> None:
    console.print(
        Panel(
            "[bold]AcmeAssist Secure Agent Workshop[/bold]\n\n"
            "Stack: LangChain tool-calling agent + custom defense-in-depth\n"
            "3rd party: Protect AI LLM Guard (optional, free/OSS)\n"
            "Risks covered: injection, data leakage, tool abuse, hallucinations\n\n"
            "1) Copy .env.example → .env and add OPENAI_API_KEY\n"
            "2) uv python install 3.12 && uv sync --python 3.12\n"
            "3) uv run python main.py offline\n"
            "4) uv run python main.py demo injection\n"
            "5) uv run python main.py chat --mode secure",
            border_style="cyan",
            title="Guardraills",
        )
    )


if __name__ == "__main__":
    # Allow `python main.py` with no args to show about
    if len(sys.argv) == 1:
        about()
    else:
        app()
