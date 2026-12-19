"""Stdlib-only OpenCopilot HTTP client & harness config generator.

Speaks strictly the public OpenAI-compatible `/v1/*` and open `/v1/fusion/*`
REST contract (see `spec/fusion-policy.schema.json`). Contains zero proprietary
scheduler, routing-engine, or inference-kernel logic.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__

DEFAULT_LOCAL_ROUTER = "http://127.0.0.1:8150/v1"
DEFAULT_CLOUD_ROUTER = "https://api.aitherium.com/v1"
OPENAW_MCP_URL = "https://opencopilot.dev/mcp"
OPENCOPILOT_MANIFEST_URL = "https://opencopilot.dev/api/copilot/manifest"

_CA_BUNDLE_CANDIDATES: tuple[Path, ...] = (
    Path.home() / ".aither" / "aithernet-ca-bundle.pem",
    Path.home() / "aithernet-ca-bundle.pem",
    Path("/app/AitherOS/Library/Data/tls/combined-ca-bundle.pem"),
    Path("/certs/ca-chain.pem"),
)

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


def _normalize_v1_base_url(url: str) -> str:
    """Normalize a router URL so it always ends cleanly with ``/v1`` (never ``/v1/v1``)."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return cleaned
    if cleaned.lower().endswith("/v1"):
        return cleaned[:-3] + "/v1"
    return f"{cleaned}/v1"


def _strip_v1_suffix(url: str) -> str:
    """Strip any trailing ``/v1`` suffix from a router URL."""
    cleaned = (url or "").strip().rstrip("/")
    if cleaned.lower().endswith("/v1"):
        return cleaned[:-3].rstrip("/")
    return cleaned


@dataclass(frozen=True)
class RouterTarget:
    base_url: str
    api_key: str | None = None

    @property
    def fusion_base_url(self) -> str:
        return f"{_normalize_v1_base_url(self.base_url)}/fusion"


def _is_internal_tls_host(host: str | None) -> bool:
    """True for loopback or RFC 6598 shared CGNAT mesh hosts using internal TLS."""
    if not host:
        return False
    cleaned = host.strip().lower().strip("[]")
    if not cleaned:
        return False
    if cleaned in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return addr.version == 4 and addr.packed[0] == 100 and 64 <= addr.packed[1] <= 127


def _find_ca_bundle() -> str | None:
    env_bundle = (os.environ.get("AITHER_CA_BUNDLE") or "").strip()
    if env_bundle:
        p = Path(env_bundle).expanduser()
        if p.is_file():
            return str(p)
    for cand in _CA_BUNDLE_CANDIDATES:
        try:
            if cand.is_file():
                return str(cand)
        except OSError:
            continue
    return None


def _ssl_context_for_url(url: str) -> ssl.SSLContext | None:
    """Return an SSLContext suited to *url* (None for plain HTTP)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        return None
    verify_internal = os.environ.get("AITHER_VERIFY_INTERNAL_TLS", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if _is_internal_tls_host(parsed.hostname) and not verify_internal:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca_bundle = _find_ca_bundle()
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def probe_router_8150(
    host: str = "127.0.0.1",
    port: int = 8150,
    timeout: float = 0.8,
) -> dict[str, Any]:
    """Probe local/mesh router on :8150 trying HTTPS first, then HTTP fallback.

    Probing HTTPS first avoids the hang that occurs when plain HTTP is sent to a
    TLS-wrapped router port, while HTTP standby routers fail TLS immediately and
    fall back to ``http://`` cleanly.
    """
    clean_host = host.strip() or "127.0.0.1"
    url_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
    last_error = ""
    for scheme in ("https", "http"):
        base = f"{scheme}://{url_host}:{port}"
        health_url = f"{base}/health"
        req = urllib.request.Request(
            health_url,
            headers={"Accept": "application/json", "User-Agent": f"openaw-copilot/{__version__}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context_for_url(health_url)) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                body = json.loads(raw) if raw.strip() else {}
                if not isinstance(body, dict):
                    body = {"raw": body}
                ok = (200 <= resp.status < 300) and bool(body.get("ok", True))
                out: dict[str, Any] = {
                    "ok": ok,
                    "scheme": scheme,
                    "base_url": f"{base}/v1",
                    "url": health_url,
                    "status": resp.status,
                }
                for k, v in body.items():
                    if k not in out:
                        out[k] = v
                return out
        except (
            ssl.SSLError,
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ) as exc:
            last_error = f"{scheme}: {exc}"
            continue
    return {
        "ok": False,
        "scheme": "",
        "base_url": f"http://{url_host}:{port}/v1",
        "url": f"http://{url_host}:{port}/health",
        "status": 0,
        "error": last_error or "router unreachable",
    }


def resolve_local_router_url(*, timeout: float = 0.8) -> str:
    """Discover the active scheme (``https://`` or ``http://``) for local :8150."""
    res = probe_router_8150(timeout=timeout)
    if res.get("ok") and res.get("base_url"):
        return str(res["base_url"]).rstrip("/")
    return DEFAULT_LOCAL_ROUTER


def resolve_router_url(router: str = "local") -> str:
    env_url = (os.environ.get("AITHER_ROUTER_URL") or os.environ.get("OPENCOPILOT_ROUTER_URL") or "").strip()
    if router == "env" and env_url:
        return _normalize_v1_base_url(env_url)
    if router == "aitherium":
        return DEFAULT_CLOUD_ROUTER
    if router.startswith(("http://", "https://")):
        return _normalize_v1_base_url(router)
    if env_url:
        return _normalize_v1_base_url(env_url)
    return _normalize_v1_base_url(resolve_local_router_url())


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
                f'export ANTHROPIC_BASE_URL="{base_url.removesuffix("/v1")}"',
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
                "pip install awdk && adk login",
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
                'export AITHER_COGNITIVE_BRICKS="awpredict,awm,awgraph,awrepl,awrecurse,awgit,awrise,microsec,awneuron,awmodel,awharness,awengine,awseal,awsettings,awrouter"',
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
    headers = {"Accept": "application/json", "User-Agent": f"openaw-copilot/{__version__}"}
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context_for_url(url)) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except ValueError:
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
    except (
        ssl.SSLError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        parsed = urllib.parse.urlparse(url)
        if parsed.port == 8150 and _is_internal_tls_host(parsed.hostname) and parsed.scheme in ("http", "https"):
            alt_scheme = "http" if parsed.scheme == "https" else "https"
            alt_url = urllib.parse.urlunparse(parsed._replace(scheme=alt_scheme))
            try:
                status, body = _http_json(alt_url, method="GET", timeout=timeout)
                return {"url": alt_url, "ok": 200 <= status < 300, "status": status, "keys": list(body.keys())[:6]}
            except (
                ssl.SSLError,
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
                ValueError,
            ) as alt_exc:
                return {"url": url, "ok": False, "status": 0, "error": f"{exc}; fallback {alt_scheme}: {alt_exc}"}
        return {"url": url, "ok": False, "status": 0, "error": str(exc)}
    except ValueError as exc:
        return {"url": url, "ok": False, "status": 0, "error": str(exc)}
