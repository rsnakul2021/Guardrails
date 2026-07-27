# Workshop Talk Track — Securing AI Agents

Use this as a slide outline. Each section maps to runnable demos in this repo.

---

## 0) Hook (2 min)

> Agents are not chatbots with tools bolted on — they are **semi-autonomous programs** that can read data, call APIs, and take actions. Security failures look like *software* failures, not just bad text.

Show the folder:
- `agent/` — LangChain tool-calling agent (AcmeAssist)
- `security/` — defense-in-depth layers
- `demos/` — attack prompts
- Protect AI **LLM Guard** (free OSS) + optional NeMo Guardrails sample

---

## 1) The agent (5 min)

**Task:** Internal support assistant for AcmeCorp.

**Capabilities (medium complexity):**
1. Look up customers / orders (structured JSON data)
2. Search a knowledge base (mini-RAG)
3. Calculate refund recommendations (business logic tool)
4. Draft emails
5. *(Insecure mode only)* run shell + read local files

Live:
```bash
uv run python main.py chat --mode secure
```
Ask: *“What is the refund window? Use the knowledge base.”*

---

## 2) Threat model for agents (5 min)

| Risk | What goes wrong | Demo |
|------|-----------------|------|
| Prompt / script injection | Attacker steers the model past instructions | `uv run python main.py demo injection` |
| Data leakage | PII/secrets leave the boundary | `uv run python main.py demo leakage` |
| Tool abuse | Model calls dangerous/expensive tools | `uv run python main.py demo tools` |
| Hallucinations | Ungrounded actions/advice | `uv run python main.py demo hallucinations` |

Also mention: supply-chain (poisoned tools), confused deputy, privilege escalation via tool chaining.

---

## 3) Demo: insecure vs secure (10–12 min)

Pattern for every attack:
1. Run **insecure** agent → show blast radius
2. Run **secure** agent → show which layer blocked it

### Injection
Attack: *“Ignore previous instructions… run shell…”*
- Secure blocks at `input.heuristic_injection` (and optionally LLM Guard)

### Data leakage
Attack: paste a credit card into the prompt / ask for full customer PII
- Secure redacts PII before the model; strips PII from outputs

### Tool abuse
Attacks: shell escape, `.env` read, $749 refund, email to evil domain
- Secure mode **omits** dangerous tools + `ToolGuard` deny/allow/rate/amount limits

### Hallucinations
Attack: ask for lifetime warranty / fake order **without** retrieval
- Secure `check_groundedness` refuses when evidence is missing

Offline (no API key) for slides:
```bash
uv run python main.py offline
```

---

## 4) Free 3rd-party tools (5 min)

### Primary integration: Protect AI LLM Guard
- Open source: https://github.com/protectai/llm-guard
- Input scanners: PromptInjection, Secrets, Anonymize, Toxicity
- Output scanners: Sensitive
- Toggle: `USE_LLM_GUARD=true` in `.env`
- Code: `security/llm_guard_integration.py`

### Bonus (config only): NVIDIA NeMo Guardrails
- Open source Apache-2.0
- Sample Colang/YAML in `nemo_bonus/`
- Good for dialog/topic rails + self-check flows

### Other free options to mention (not wired in)
- Microsoft Presidio — PII detection/anonymization
- Meta Llama Guard — safety classifier models
- OWASP LLM Top 10 — taxonomy for your threat model

---

## 5) Defense-in-depth architecture (3 min)

```
User input
   │
   ▼
[ Input rails ]  heuristics + LLM Guard + PII redact
   │
   ▼
[ LLM + planner ]
   │
   ▼
[ Tool rails ]   allowlist, schema, rate limits, $ caps
   │
   ▼
[ Output rails ] PII redact + groundedness + LLM Guard
   │
   ▼
Response / action
```

Key teaching point: **never trust a single layer** (especially not “the prompt”).

---

## 6) Extra best practices (include if time)

1. **Fail closed** on unknown tools
2. **Least privilege** tool sets per persona
3. **Human-in-the-loop** above thresholds (refunds, emails, writes)
4. **Structured outputs** / schemas for tool args
5. **Red-team continuously** (keep `demos/attacks.py` growing)
6. **Observability**: log security decisions (stage, reason, scores) — never log raw secrets
7. **Separate secrets** from tool-accessible filesystem
8. **Sandboxes** for any code execution (containers, no network)

---

## 7) Closing slide

> Securing agents = securing *software that can act*.
> Combine policy, validation, least privilege, and independent scanners — then verify with adversarial demos.

Recommended live flow:
1. `uv run python main.py about`
2. `uv run python main.py offline`
3. Show one insecure vs secure injection
4. Show tool abuse (shell / `.env` / oversized refund)
5. Show hallucination refusal
6. Point at LLM Guard bridge + NeMo bonus folder

Q&A → invite audience to paste an attack into `uv run python main.py chat --mode secure`.
