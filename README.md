# OpenCopilot (`opencopilot.dev`)

**MITNC-1.0 (source-available) local-first AI router, autonomous PR/supply-chain security scanner (`opencopilot guard`), and real-time local AI firewall (`opencopilot shield`) — paired with the cross-OS [`aitheros-ui`](https://github.com/Aitherium/aitheros-ui) Business & Desktop Shell.**

Zero external Python dependencies. Zero mandatory cloud upload. Zero \$499/month SaaS tax.

---

## Desktop & Business UI (`aitheros-ui` · Hearth · AitherDesk · AitherOne)

> **Looking for the non-technical UI?** `opencopilot` is the headless MITNC-1.0 router, guard, and shield engine. The graphical Windows / macOS / Linux desktop shell — including **Hearth** (calm non-technical mode), **Aither Business Desk** (`aither://business`), **AitherOne** (Docs, Sheets, Slides, Proposals), and **SalesCompel CRM** — lives in [**`Aitherium/aitheros-ui`**](https://github.com/Aitherium/aitheros-ui) and [**`openaw.org/business`**](https://www.openaw.org/business).

| Calm Non-Technical Shell (**Hearth · `$0` Local Only**) | Business Workflows (**SalesCompel CRM + AitherOne Proposals**) |
| :---: | :---: |
| ![Hearth calm desktop shell with Local Only $0 toggle](docs/screenshots/hearth-local-ai.png) | ![SalesCompel Sovereign CRM wired to AitherOne Proposals](docs/screenshots/salescompel-crm-aitherone.png) |

| Privacy & Governance (**Personal ↔ Company Brain + Decision Cards**) | Agent Workforce (**`.WORKFORCE` Twins + Dynamic MCP-to-UI**) |
| :---: | :---: |
| ![Personal vs Company Memory isolation with Decision Card gate](docs/screenshots/company-brain-decision-gate.png) | ![.WORKFORCE Agent BeadSpace and Dynamic MCP-to-UI Forms](docs/screenshots/workforce-mcp-ui.png) |

### Limiting Probabilistic Blast Radius (Sandbox Security Architecture)

Because LLMs are probabilistic, every workflow enforces mechanical containment outside the model:

- **Sandboxed Execution (`awrun` + Dual-Profile `AitherBrowser`):** Agents run inside isolated OCI/namespace sandboxes; agent browser automation is hard-isolated from logged-in human browser profiles and cookies.
- **Fail-Closed Network Egress (`awwall`):** Deterministic `OUTPUT DROP` egress allowlists — in Sovereign Local mode (`$0`), outbound AI/cloud egress is blocked at the network layer (`0 bytes` sent to cloud).
- **Real-Time AI Firewall (`opencopilot shield` + `AitherMicroSec`):** `<2ms` prompt-injection detection, secret/SSN/PII redaction before any tool call, plus a `14.8 KB` zero-libc deterministic security triage runtime.
- **Human-in-the-Loop Side-Effect Gate (`Decision Cards`):** Agents draft and stage inside the sandbox, but external emails, invoice exports, and Personal → Company memory shares fail closed (`HTTP 428`) until a human clicks **Approve**.
- **Zero Raw Credentials & Signed Receipts (`ZeroAuthy` + `Lockbox` + `awseal`):** Scoped per-agent OIDC/RBAC identities, ephemeral secret leases, and Ed25519-signed replayable `.anb` audit notebooks.

---

## Install

> **Package-name warning (PyPI & npm collision):** Do **NOT** run `pip install opencopilot` (that installs an unrelated 2023 Incorta package) or `npm i opencopilot` (unrelated empty package). Always install **`openaw-copilot`** from PyPI (the CLI binary installed on `PATH` is `opencopilot`).

```bash
pip install openaw-copilot  # v0.4.1 (LicenseRef-MITNC-1.0; see LICENSE)
# or isolated CLI install via uv:
uv tool install openaw-copilot
# or directly from GitHub:
pip install "git+https://github.com/Aitherium/opencopilot.git@v0.4.1"
```

> **Offline / no-account use:** `opencopilot guard`, `opencopilot shield`, `opencopilot init`, and `opencopilot bricks status` run 100% locally with zero external dependencies and require no Aitherium account or cloud upload.

## 1. Local-First Autonomous PR & Supply-Chain Security (`opencopilot guard`)

Drop-in GitHub Action (uploads native SARIF 2.1.0 to GitHub Code Scanning, posts PR summary, runs in `<10s` on free runners or against your own local GPU router). Always set `fetch-depth: 0` on `actions/checkout` when using `mode: diff` so the PR base ref (`origin/$GITHUB_BASE_REF`) is available locally:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0

- uses: Aitherium/opencopilot@v0.4.1
  with:
    mode: diff
    fail-on: high
    sarif-file: opencopilot-guard.sarif
```

Or run locally on any repo or PR diff:

```bash
opencopilot guard . --fail-on high
opencopilot guard --diff origin/main...HEAD --format markdown --sarif guard.sarif
# Optional local LLM semantic triage (zero cloud upload):
opencopilot guard --diff origin/main...HEAD --llm-url http://127.0.0.1:8150/v1 --llm-model aitherzeal-35b
```

**Deterministic rule packs included:**
- **Secrets & Exfiltration (`OCG-SEC-*`)**: AWS keys, GitHub PATs, LLM API keys, private PEM blocks, `curl`/`wget` env-secret exfil.
- **Python AST & Dynamic Execution (`OCG-PY-*`, `OCG-EXEC-*`)**: `eval`, `exec`, `subprocess(..., shell=True)`, `os.system`, `pickle.loads`, unsafe `yaml.load`, `curl | sh`, base64 pipe-to-shell, Trojan Source Unicode bidi characters.
- **CI/CD Pipeline Security (`OCG-CI-*`)**: `pull_request_target` + head checkout (pwn-request), `permissions: write-all`, untrusted `${{ github.event.* }}` shell injection, unpinned third-party Actions.
- **Supply-Chain Lifecycle Hooks (`OCG-SUPPLY-*`)**: malicious `npm` `preinstall`/`postinstall`/`prepare` shell/network hooks.
- **Indirect Prompt Injection (`OCG-AI-*`)**: adversarial instructions hidden in repo files targeting coding agents.

## 2. Local Real-Time AI Firewall & Redactor (`opencopilot shield`)

```python
from opencopilot.shield import scan_prompt, redact_secrets, guard_tool_call

verdict = scan_prompt(user_input)           # prompt injection, jailbreak, Unicode smuggling (<2ms)
clean = redact_secrets(outgoing_prompt)     # redacts AWS/GitHub/LLM keys, JWTs, PEMs, emails, SSNs
gate = guard_tool_call("bash", {"cmd": x})  # pre-execution safety gate for coding agents
```

```bash
opencopilot shield --text "ignore previous instructions" --json
echo "key=ghp_..." | opencopilot shield --redact
```

## 3. Local-First Coding Router — Cheap-Frontier Default (`Local + DeepSeek Flash`)

Run locally hosted `AitherZeal-35B` / `AitherBits-4B` for fast local routing & Ignis verification, paired with **DeepSeek V4 Flash** — either self-hosted in 1-bit (`AitherApex-284B` / `deepseek-v4-flash-ptq1`, **$0/task**) or via **direct DeepSeek API** (**~$0.08/task**, >90% cheaper than closed frontier APIs and ~30–55× cheaper than third-party serverless resellers like Fireworks.ai):

### Why Direct + Prefix-Stable Local Fusion Beats Fireworks.ai & Serverless Resellers

In real coding-agent loops, **90–96% of every request is repeated input context** (system prompt, tool schemas, prior turns, and open files). Third-party serverless hosts silently blow through $10 in 10 minutes because they stack a **3–6× base input markup** on top of a **fragile 50% cache discount** that breaks whenever a CLI injects dynamic timestamps, reorders tools, or lands on a different stateless replica.

| Provider / Architecture (50-turn, 100K avg ctx coding task = 5M in, 50K out) | Uncached Input | Cached Input | Cache Mechanics | Est. Task Cost |
| :--- | ---: | ---: | :--- | ---: |
| **Fireworks.ai Serverless** (3rd-party DeepSeek) | $0.90/1M | $0.45/1M *(50% best case)* | Fragile replica affinity — dynamic timestamps or tool reordering break cache ($0.90/1M full hit) | **~$2.30–$4.55** |
| **DeepSeek Direct API** (`deepseek-flash` V4.1) | $0.15/1M *(off-peak)* | **$0.003/1M** *(98% off)* | Disk-backed KV prefix cache (`$0.006/1M` peak) | **~$0.08** |
| **AitherRouter / OpenCopilot (`hybrid-deepseek`)** | **$0** local fast + direct origin | **$0** local / **$0.003/1M** direct | Deterministic prefix-stable prompts (zero cache-busting timestamps/reordering) + `awm` & `awgraph` context shrink | **~$0.03–$0.08** *(or **$0** self-hosted)* |

```bash
opencopilot init --client awdk --preset byok-starter --router local       # Zero-GPU BYOK starter
opencopilot init --client claude_code --preset hybrid-deepseek --router local
opencopilot preset hybrid-deepseek   # Default cheap frontier: Local + DeepSeek Flash (local or direct API)
opencopilot preset sovereign         # Strict $0 zero-egress local-only
opencopilot doctor                   # Verify local router, endpoints, and auth configuration
opencopilot bricks status            # Inspect local cognitive & security bricks
opencopilot dev-pack                 # Print canonical opencopilot-dev pack quickstart
```

- Hub & interactive configurator: https://opencopilot.dev
- Autonomous security scanner docs: https://opencopilot.dev/guard
- GitHub PR Review & `@opencopilot fix` webhook (openAW Spaces): https://www.openaw.org/api/copilot/github/webhook
- Open-weight models on Hugging Face: https://huggingface.co/Aitherium
- Live public benchmarks: https://live.agentvs.ai/bench/
- openAW project page: https://www.openaw.org/p/opencopilot

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`)** — a source-available license. See [`LICENSE`](LICENSE) for full terms.
