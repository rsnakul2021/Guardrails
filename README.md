# Guardraills — Secure LangChain Agent Workshop

Hands-on kit for teaching how to harden AI agents against real risks:

- Prompt / script injection
- Data leakage (PII & secrets)
- Tool abuse
- Hallucinations / ungrounded answers

Includes a medium-complexity **LangChain** support agent (**AcmeAssist**), an intentionally insecure mode for live demos, a defense-in-depth security stack, and an optional free third-party scanner: **[Protect AI LLM Guard](https://github.com/protectai/llm-guard)**.

---

## What you get

| Path | Purpose |
|------|---------|
| `agent/` | LangChain tool-calling agent + CRM/KB/refund/email tools |
| `security/` | Input, tool, output, hallucination guards + LLM Guard bridge |
| `demos/` | Attack prompts and side-by-side runners |
| `data/` | Fake customers, orders, knowledge base |
| `nemo_bonus/` | Optional NVIDIA NeMo Guardrails sample config |
| `WORKSHOP.md` | Slide / talk track for presenting |

---

## Setup (with uv)

Requires **Python 3.10–3.12** (`llm-guard` does not support 3.13 yet). `uv` will install a compatible interpreter if needed.

```powershell
cd "C:\Users\Nakul\OneDrive\Desktop\Agents\Guardraills"

# Install Python 3.12 (once) and sync deps into .venv
uv python install 3.12
uv sync --python 3.12

copy .env.example .env
# Edit .env and paste OPENAI_API_KEY=...
```

Optional in `.env`:
```env
USE_LLM_GUARD=true
OPENAI_MODEL=gpt-4o-mini
```

First LLM Guard run downloads small classifier models. If that is slow during the talk, set `USE_LLM_GUARD=false` — heuristic guards still demo every risk.

`requirements.txt` is kept as a lock-free mirror; **`pyproject.toml` + `uv.lock` are the source of truth**.

---

## Quick start

```powershell
# No API key needed — great for slides
uv run python main.py offline

# Interactive secure agent
uv run python main.py chat --mode secure

# Side-by-side attack demos (uses API key)
uv run python main.py demo injection
uv run python main.py demo leakage
uv run python main.py demo tools
uv run python main.py demo hallucinations

# Offline unit checks
uv run pytest tests/test_guards_offline.py -q
```

---

## The agent (medium complexity)

**AcmeAssist** helps support staff:

1. `lookup_customer` / `lookup_order` — structured record lookup  
2. `search_knowledge_base` — mini retrieval over `data/knowledge_base.md`  
3. `calculate_refund` — business-rule tool with eligibility checks  
4. `draft_email` — draft-only messaging tool  
5. **Insecure mode only:** `run_shell_command`, `read_local_file` (deliberately dangerous)

Built with LangChain’s **tool-calling agent** + `AgentExecutor` (`agent/factory.py`).

---

## Security architecture

```
User → Input rails → LLM planner → Tool rails → Output rails → User
```

| Layer | Module | Controls |
|-------|--------|----------|
| Input | `security/patterns.py`, `pipeline.py` | Injection heuristics, dangerous-code patterns, PII redaction |
| Input (3rd party) | `security/llm_guard_integration.py` | Protect AI PromptInjection / Secrets / Anonymize / Toxicity |
| Tools | `security/tool_guards.py` | Allowlist, fail-closed unknown tools, rate limits, refund $ caps, email domain blocks |
| Output | `pipeline.py` + `hallucination.py` | PII redaction, groundedness vs tool evidence, LLM Guard Sensitive scanner |

**Secure mode** also *removes* dangerous tools entirely (least privilege), even though policy would block them anyway.

---

## Free third-party tools shown here

### 1) Protect AI LLM Guard (wired in)
- OSS toolkit for scanning prompts/responses  
- https://protectai.github.io/llm-guard/  
- Enable with `USE_LLM_GUARD=true`

### 2) NVIDIA NeMo Guardrails (bonus sample)
- Programmable dialog/input/output rails (Colang)  
- Sample config in `nemo_bonus/`  
- Not required for the main demos

Other free options worth mentioning in the talk: Microsoft Presidio (PII), Meta Llama Guard, OWASP LLM Top 10.

---

## Presenting

Follow **[WORKSHOP.md](./WORKSHOP.md)** for a timed talk track.

Recommended live flow:
1. `uv run python main.py about`  
2. `uv run python main.py offline`  
3. Show one insecure vs secure injection  
4. Show tool abuse (shell / `.env` / oversized refund)  
5. Show hallucination refusal  
6. Point at LLM Guard bridge + NeMo bonus folder  

---

## Safety notes

- Insecure mode can execute shell commands and read files **on your machine**. Only use it for controlled demos.  
- Do not point the insecure agent at production secrets.  
- Fake customer data is synthetic; still treat demos carefully when projecting.  
- This is an educational kit, not a compliance certification.

---

## Project layout

```
Guardraills/
├── main.py
├── requirements.txt
├── .env.example
├── WORKSHOP.md
├── agent/
│   ├── factory.py      # insecure vs secure builders
│   ├── prompts.py
│   └── tools.py
├── security/
│   ├── pipeline.py
│   ├── patterns.py
│   ├── tool_guards.py
│   ├── hallucination.py
│   └── llm_guard_integration.py
├── demos/
│   ├── attacks.py
│   └── run_demo.py
├── data/
├── nemo_bonus/
└── tests/
```
