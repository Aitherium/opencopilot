# OpenCopilot

**Open-source CLI, client SDK, and open specification for routing coding agents through [Aither Router](https://aitherium.com/router/) and [openAW](https://www.openaw.org/copilot).**

[![Website](https://img.shields.io/badge/web-opencopilot.dev-5FA8FF)](https://opencopilot.dev)
[![openAW](https://img.shields.io/badge/ecosystem-openaw.org-38D39F)](https://www.openaw.org/copilot)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

OpenCopilot gives developers one open, standardized client and policy schema to connect **Claude Code**, **Codex CLI**, **Cursor**, **Cline**, **Aider**, **Discord**, and **openAW MCP** to a local-first multi-model coding router — without vendor lock-in.

> **Open-Core Architecture:** This repository contains the Apache-2.0 client CLI, harness config generators, OpenAI-compatible router adapter, and `/v1/fusion/*` open policy specification. The underlying local GPU inference engine (`awzeal`), multi-GPU `AitherMicroScheduler`, and `AitherOS Fusion Center` orchestration spine are operated via [Aither Router](https://aitherium.com/router/) and [Aitherium](https://aitherium.com/).

## Quick Start

```bash
pip install -e .

# Check local Aither Router (:8150) & openAW MCP connectivity
opencopilot doctor

# Generate ready-to-use config for your coding harness
opencopilot init --client claude_code --preset balanced --router local
opencopilot init --client codex --preset sovereign --router local
opencopilot init --client cursor --preset balanced --router aitherium
opencopilot init --client openaw_mcp
```

## Routing Presets (Open Policy Contract)

OpenCopilot speaks the open `/v1/fusion/*` REST contract (see [`spec/fusion-policy.schema.json`](spec/fusion-policy.schema.json)):

| Preset | Default Cap | Target Use Case |
| --- | --- | --- |
| `sovereign` | `$0.00/task` | 100% local GPU execution via Aither Router (`:8150`), zero cloud calls |
| `balanced` | `$1.00/task` | Local-first execution with conditional BYOK frontier escalation |
| `max` | `$2.50/task` | Local scouting paired with aggressive BYOK frontier closing |

Switch your active workspace preset on a running router:

```bash
opencopilot preset balanced --max-task-cost 1.00
```

## Connect to openAW MCP

Add OpenCopilot & openAW directly to any MCP-compatible coding agent:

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

- **Live Hub:** https://opencopilot.dev
- **openAW Integration:** https://www.openaw.org/copilot
- **Aither Router (Local Coding Pass):** https://aitherium.com/router/
- **API Manifest:** https://opencopilot.dev/api/copilot/manifest

## License

Apache License 2.0 — see [LICENSE](LICENSE).
