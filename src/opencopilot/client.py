"""Stdlib-only OpenCopilot HTTP client & harness config generator.

Speaks strictly the public OpenAI-compatible `/v1/*` and open `/v1/fusion/*`
REST contract (see `spec/fusion-policy.schema.json`). Contains zero proprietary
scheduler, routing-engine, or inference-kernel logic.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_LOCAL_ROUTER = "http://127.0.0.1:8150/v1"
DEFAULT_CLOUD_ROUTER = "https://api.aitherium.com/v1"
OPENAW_MCP_URL = "https://opencopilot.dev/mcp"
OPENCOPILOT_MANIFEST_URL = "https://opencopilot.dev/api/copilot/manifest"

PRESETS: dict[str, dict[str, Any]] = {
    "sovereign": {
        "id": "sovereign",
        "label": "Sovereign ($0/task)",
        "max_task_cost_usd": 0.0,
        "model": "aitherzeal-35b",
        "requires_byok": False,
    },
    "balanced": {
        "id": "balanced",
        "label": "Balanced (~$0.35/task)",
        "max_task_cost_usd": 1.0,
        "model": "aither-fusion-balanced",
        "requires_byok": True,
    },
    "max": {
        "id": "max",
        "label": "Max Frontier (~$1.50/task)",
        "max_task_cost_usd": 2.5,
        "model": "aither-fusion-max",
        "requires_byok": True,
    },
}


@dataclass(frozen=True)
class RouterTarget:
    base_url: str
    api_key: str | None = None

    @property
    def fusion_base_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/fusion"


def resolve_router_url(router: str = "local") -> str:
    env_url = os.environ.get("AITHER_ROUTER_URL") or os.environ.get("OPENCOPILOT_ROUTER_URL")
    if router == "env" and env_url:
        return env_url.rstrip("/")
    if router == "aitherium":
        return DEFAULT_CLOUD_ROUTER
    if router.startswith("http://") or router.startswith("https://"):
        return router.rstrip("/")
    return (env_url or DEFAULT_LOCAL_ROUTER).rstrip("/")


def render_client_config(
    client: str = "awdk",
    preset: str = "balanced",
    router: str = "local",
) -> dict[str, str]:
    """Generate a ready-to-use configuration snippet for the requested coding harness."""
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset '{preset}'. Choose one of: {', '.join(PRESETS)}")

    p = PRESETS[preset]
    base_url = DEFAULT_CLOUD_ROUTER if router == "aitherium" else resolve_router_url(router)
    fusion_url = f"{base_url}/fusion"
    model_id = p["model"]

    if client == "claude_code":
        snippet = "\n".join(
            [
                f"# Route Claude Code through OpenCopilot + Aither Router ({p['label']})",
                f'export ANTHROPIC_BASE_URL="{base_url[:-3] if base_url.endswith("/v1") else base_url}"',
                'export ANTHROPIC_AUTH_TOKEN="${AITHER_ROUTER_KEY:-local-sovereign}"',
                f'export ANTHROPIC_MODEL="{model_id}"',
                f'curl -sS -X PUT "{fusion_url}/policy" \\',
                '  -H "Content-Type: application/json" \\',
                f'  -d \'{{"preset":"{preset}","max_task_cost_usd":{p["max_task_cost_usd"]}}}\'',
                "claude",
            ]
        )
        return {"client": client, "filename": "shell (Claude Code)", "snippet": snippet}

    if client == "codex":
        snippet = "\n".join(
            [
                f"# OpenCopilot + Aither Router ({p['label']})",
                'model_provider = "opencopilot"',
                f'model = "{model_id}"',
                "",
                "[model_providers.opencopilot]",
                'name = "OpenCopilot via Aither Router"',
                f'base_url = "{base_url}"',
                'env_key = "AITHER_ROUTER_KEY"',
                'wire_api = "responses"',
            ]
        )
        return {"client": client, "filename": "~/.codex/config.toml", "snippet": snippet}

    if client == "cursor":
        snippet = json.dumps(
            {
                "provider": "openai-compatible",
                "apiBase": base_url,
                "model": model_id,
                "apiKey": "${AITHER_ROUTER_KEY}",
                "fusionPreset": preset,
                "maxTaskCostUsd": p["max_task_cost_usd"],
                "openawMcp": OPENAW_MCP_URL,
            },
            indent=2,
        )
        return {"client": client, "filename": "Cursor / Cline / Continue", "snippet": snippet}

    if client == "openaw_mcp":
        snippet = json.dumps(
            {
                "mcpServers": {
                    "openaw": {
                        "url": OPENAW_MCP_URL,
                        "transport": "streamable-http",
                    }
                }
            },
            indent=2,
        )
        return {"client": client, "filename": "mcp_config.json", "snippet": snippet}

    if client == "discord":
        snippet = "\n".join(
            [
                "# Discord (awdiscord Fusion plugin)",
                "/fusion_presets",
                f"/fusion_set_preset preset:{preset} max_task_cost_usd:{p['max_task_cost_usd']}",
                "/fusion_policy",
                "/fusion_usage",
            ]
        )
        return {"client": client, "filename": "Discord slash commands", "snippet": snippet}

    if client == "awdk":
        byok_line = (
            "adk secret set OPENROUTER_API_KEY --stdin"
            if p["requires_byok"]
            else "# Sovereign preset runs 100% locally — no cloud key required"
        )
        snippet = "\n".join(
            [
                "# Install awdk & sign in via openAW / Aitherium device flow",
                "pip install aither-adk && adk login",
                byok_line,
                f'export AITHER_ROUTER_URL="{base_url}"',
                f'export AITHER_FUSION_PRESET="{preset}"',
                f'adk solve --fusion --preset {preset} "Fix the failing tests and verify with pytest"',
            ]
        )
        return {"client": client, "filename": "shell (awdk CLI)", "snippet": snippet}

    if client == "awsh":
        snippet = "\n".join(
            [
                f'export AITHER_ROUTER_URL="{base_url}"',
                f'export AITHER_FUSION_PRESET="{preset}"',
                'export AITHER_COGNITIVE_BRICKS="awpredict,awm,awgraph,awrepl,awrecurse,awgit,awrise,microsec,awneuron"',
                "awsh --toolsets aitheros,aw_stack",
            ]
        )
        return {"client": client, "filename": "shell (awsh TUI)", "snippet": snippet}

    raise ValueError(f"Unsupported client '{client}'")


def _http_json(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    api_key: str | None = None,
    timeout: float = 8.0,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "User-Agent": "openaw-copilot/0.3.0"}
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"error": raw[:300]}
        return exc.code, body


def set_router_policy(
    target: RouterTarget,
    preset: str,
    max_task_cost_usd: float | None = None,
    tenant_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset '{preset}'")
    body: dict[str, Any] = {
        "preset": preset,
        "max_task_cost_usd": (
            PRESETS[preset]["max_task_cost_usd"] if max_task_cost_usd is None else float(max_task_cost_usd)
        ),
    }
    if tenant_id:
        body["tenant_id"] = tenant_id
    return _http_json(f"{target.fusion_base_url}/policy", method="PUT", payload=body, api_key=target.api_key)


def probe_endpoint(url: str, timeout: float = 5.0) -> dict[str, Any]:
    try:
        status, body = _http_json(url, method="GET", timeout=timeout)
        return {"url": url, "ok": 200 <= status < 300, "status": status, "keys": list(body.keys())[:6]}
    except Exception as exc:
        return {"url": url, "ok": False, "status": 0, "error": str(exc)}
