# OpenCopilot (`opencopilot.dev`)

**Apache-2.0 local-first AI coding router, autonomous PR/supply-chain security scanner (`opencopilot guard`), and real-time local AI firewall (`opencopilot shield`).**

Zero external Python dependencies. Zero mandatory cloud upload. Zero \$499/month SaaS tax.

## Install

```bash
pip install openaw-copilot  # v0.4.1 (Apache-2.0)
# or from GitHub:
pip install "git+https://github.com/Aitherium/opencopilot.git@v0.4.1"
```

## 1. Local-First Autonomous PR & Supply-Chain Security (`opencopilot guard`)

Drop-in 4-line GitHub Action (uploads native SARIF 2.1.0 to GitHub Code Scanning, posts PR summary, runs in `<10s` on free runners or against your own local GPU router):

```yaml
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

Run locally hosted `AitherZeal-35B` / `AitherBits-4B` for fast local routing & Ignis verification, paired with **DeepSeek V4 Flash** — either self-hosted in 1-bit (`AitherApex-284B` / `deepseek-v4-flash-ptq1`, **$0/task**) or via DeepSeek API (**~$0.08/task**, >90% cheaper than closed frontier APIs):

```bash
opencopilot init --client claude_code --preset hybrid-deepseek --router local
opencopilot preset hybrid-deepseek   # Default cheap frontier: Local + DeepSeek Flash (local or API)
opencopilot preset sovereign         # Strict $0 zero-egress local-only
opencopilot dev-pack
```

- Hub & interactive configurator: https://opencopilot.dev
- Autonomous security scanner docs: https://opencopilot.dev/guard
- GitHub PR Review & `@opencopilot fix` webhook (openAW Spaces): https://www.openaw.org/api/copilot/github/webhook
- Open-weight models on Hugging Face: https://huggingface.co/Aitherium
- Live public benchmarks: https://live.agentvs.ai/bench/
- openAW project page: https://www.openaw.org/p/opencopilot
