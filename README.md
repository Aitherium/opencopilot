# OpenCopilot

**Open-source CLI, client SDK, Dev Env Pack, and open specification for routing coding agents through [Aither Router](https://aitherium.com/router/) and [openAW](https://www.openaw.org/copilot).**

[![Website](https://img.shields.io/badge/web-opencopilot.dev-5FA8FF)](https://opencopilot.dev)
[![openAW Project](https://img.shields.io/badge/openAW-p%2Fopencopilot-38D39F)](https://www.openaw.org/p/opencopilot)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

OpenCopilot gives developers one open, standardized client and policy schema to connect **AitherZeal-35B**, **`awdk`**, **`awsh` TUI**, **Claude Code**, **Codex CLI**, **Cursor**, **Cline**, **ForgeIDE**, **Discord**, and **openAW MCP** to a local-first multi-model coding router — without vendor lock-in.

> **Open-Core Architecture:** This repository contains the Apache-2.0 client CLI, harness config generators, OpenAI-compatible router adapter, and `/v1/fusion/*` open policy specification. The underlying local GPU inference engine, multi-GPU scheduler, and Fusion orchestration spine are operated via [Aither Router](https://aitherium.com/router/) and [Aitherium](https://aitherium.com/).

## OpenCopilot Dev Env Pack (`AitherZeal-35B` + `awdk` + `awsh` TUI)

Turn a fresh workstation into a local-first coding environment in 3 commands:

```bash
pip install aither-adk opencopilot-cli
adk login && adk pack enable opencopilot.dev
adk harness up && awsh
```

Or via **AitherZero** (Windows / Linux / macOS under PowerShell 7):

```powershell
Invoke-AitherPlaybook -Name opencopilot-dev
```

Print the full Dev Env Pack manifest at any time:

```bash
opencopilot dev-pack --preset balanced
opencopilot dev-pack --json
```

### What the Dev Env Pack Wires Together

| Layer | Identifier | Purpose |
| --- | --- | --- |
| **Local Flagship Model** | `aitherzeal-35b` (`llm_serving/recipes/aitherzeal-35b.yaml`) | Local `$0` coding & orchestration (`:8126` 5090 / `:8124` Spark) |
| **Tool Pack (`awpack`)** | `opencopilot.dev` | Agent tools: status probe, client config, live preset switch, bootstrap plan |
| **Terminal UI (`awsh`)** | `adk harness up && awsh` (`:8362`) | Multi-harness TUI driving `awdk`, Claude Code, Codex, Gemini, Aider |
| **Settings Sync (`awsettings`)** | `opencopilot` domain (`~/.aither/opencopilot.json`) | Syncs preset, default model & caps across machines; keeps local URLs & BYOK keys at home |
| **Agent Skill (`awskill`)** | `opencopilot-dev-pack` | Drop-in skill for Antigravity, Claude Code, Codex, and `awdk` |
| **Playbook (`AitherZero`)** | `opencopilot-dev.psd1` | Reproducible workstation provisioning via `Invoke-AitherPlaybook` |

## Harness Config Generator (`opencopilot init`)

```bash
# Check local Aither Router (:8150) & opencopilot.dev reachability
opencopilot doctor

# Generate copy-paste config for any supported coding client
opencopilot init --client claude_code --preset balanced --router local
opencopilot init --client codex --preset sovereign --router local
opencopilot init --client cursor --preset balanced --router aitherium
opencopilot init --client openaw_mcp
opencopilot init --client discord
```

## Routing Presets (Open Policy Contract)

OpenCopilot speaks the open `/v1/fusion/*` REST contract (see [`spec/fusion-policy.schema.json`](spec/fusion-policy.schema.json)):

| Preset | Default Cap | Target Use Case |
| --- | --- | --- |
| `sovereign` | `$0.00/task` | 100% local GPU execution via Aither Router (`:8150`), zero cloud calls |
| `balanced` | `$1.00/task` | Local-first execution with conditional BYOK frontier escalation |
| `max` | `$2.50/task` | Local scouting paired with aggressive BYOK frontier closing |

```bash
opencopilot preset balanced --max-task-cost 1.00
```

## Connect to openAW MCP

```json
{
  "mcpServers": {
    "openaw": {
      "url": "https://opencopilot.dev/mcp",
      "transport": "streamable-http"
    }
  }
}
```

## Links

- **Live Landing & Interactive Configurator:** https://opencopilot.dev
- **openAW Native Route:** https://www.openaw.org/copilot
- **openAW Project Hub:** https://www.openaw.org/p/opencopilot
- **Aither Router (Local Coding Pass):** https://aitherium.com/router/
- **API Manifest:** https://opencopilot.dev/api/copilot/manifest

## License

Apache License 2.0 — see [LICENSE](LICENSE).
