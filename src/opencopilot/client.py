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
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__

DEFAULT_LOCAL_ROUTER = "http://127.0.0.1:8150/v1"
DEFAULT_CLOUD_ROUTER = "https://mcp.aitherium.com/v1"
FALLBACK_CLOUD_ROUTER = "https://api.aitherium.com/v1"
OPENAW_MCP_URL = "https://opencopilot.dev/mcp"
OPENCOPILOT_MANIFEST_URL = "https://opencopilot.dev/api/copilot/manifest"
LOCAL_CPU_PORTS: tuple[int, ...] = (8080, 8090, 8200, 8209, 11434)
DEFAULT_LOCAL_MODEL = "aitherzeal-35b"

_CA_BUNDLE_CANDIDATES: tuple[Path, ...] = (
    Path.home() / ".aither" / "aithernet-ca-bundle.pem",
    Path.home() / "aithernet-ca-bundle.pem",
    Path("/certs/ca-chain.pem"),
)

PRESETS: dict[str, dict[str, Any]] = {
    "byok-starter": {
        "id": "byok-starter",
        "label": "BYOK Starter (Zero GPU · Your Frontier Key)",
        "max_task_cost_usd": 0.0,
        "model": "byok-frontier",
        "requires_byok": True,
        "require_local_gpu": False,
        "allow_cloud_egress": True,
    },
    "sovereign": {
        "id": "sovereign",
        "label": "Sovereign ($0/task)",
        "max_task_cost_usd": 0.0,
        "model": "aitherzeal-35b",
        "requires_byok": False,
        "allow_cloud_egress": False,
    },
    "balanced": {
        "id": "balanced",
        "label": "Balanced (~$0.35/task)",
        "max_task_cost_usd": 1.0,
        "model": "aither-fusion-balanced",
        "requires_byok": True,
        "allow_cloud_egress": True,
    },
    "max": {
        "id": "max",
        "label": "Max Frontier (~$1.50/task)",
        "max_task_cost_usd": 2.5,
        "model": "aither-fusion-max",
        "requires_byok": True,
        "allow_cloud_egress": True,
    },
    "fast": {
        "id": "fast",
        "label": "Fast Compact Local ($0/task)",
        "max_task_cost_usd": 0.0,
        "model": "aither-fusion-fast",
        "requires_byok": False,
        "allow_cloud_egress": False,
        "fast_model": "aitherbits-4b-v2",
        "architect_model": "aitherbits-4b-v2",
        "builder_model": "aitherbits-4b-v2",
        "closer_model": "aitherbits-4b-v2",
    },
    "local-cpu": {
        "id": "local-cpu",
        "label": "Local CPU Serialized ($0/task)",
        "max_task_cost_usd": 0.0,
        "model": "aitherbits-4b-v3-omni",
        "requires_byok": False,
        "allow_cloud_egress": False,
        "fast_model": "aitherbits-4b-v3-omni",
        "architect_model": "aitherbits-4b-v3-omni",
        "builder_model": "aitherbits-4b-v3-omni",
        "closer_model": "aitherbits-4b-v3-omni",
    },
    "hybrid-deepseek": {
        "id": "hybrid-deepseek",
        "label": "Hybrid Local + DeepSeek (~$0.15/task)",
        "max_task_cost_usd": 1.0,
        "model": "aither-fusion-hybrid-deepseek",
        "requires_byok": True,
        "allow_cloud_egress": True,
        "fast_model": "aitherbits-4b-v3-omni",
        "architect_model": "deepseek-chat",
        "builder_model": "deepseek-chat",
        "closer_model": "deepseek-reasoner",
    },
    "hybrid-neon": {
        "id": "hybrid-neon",
        "label": "Hybrid Local + Gemini 4 Neon (~$0.18/task)",
        "max_task_cost_usd": 1.0,
        "model": "aither-fusion-hybrid-neon",
        "requires_byok": True,
        "allow_cloud_egress": True,
        "fast_model": "aitherbits-4b-v3-omni",
        "architect_model": "gemini-4-neon",
        "builder_model": "gemini-4-neon",
        "closer_model": "gemini-4-neon",
    },
    "hybrid-deepseek-neon": {
        "id": "hybrid-deepseek-neon",
        "label": "Hybrid Local + DeepSeek Flash + Gemini Neon (~$0.20/task)",
        "max_task_cost_usd": 1.0,
        "model": "aither-fusion-balanced",
        "requires_byok": True,
        "allow_cloud_egress": True,
        "fast_model": "aitherbits-4b-v3-omni",
        "architect_model": "gemini-4-neon",
        "builder_model": "deepseek-v4-flash",
        "closer_model": "gemini-4-neon",
    },
    "cloud-byok": {
        "id": "cloud-byok",
        "label": "Cloud BYOK (DeepSeek Flash + Gemini Neon)",
        "max_task_cost_usd": 2.0,
        "model": "deepseek-v4-flash",
        "requires_byok": True,
        "allow_cloud_egress": True,
        "fast_model": "deepseek-v4-flash",
        "architect_model": "gemini-4-neon",
        "builder_model": "deepseek-v4-flash",
        "closer_model": "gemini-4-neon",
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


def _aither_dir() -> Path:
    """Return the Aither state directory (``~/.aither`` or ``$AITHER_HOME``)."""
    raw = (os.environ.get("AITHER_HOME") or "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".aither"


def _read_json_dict(path: Path) -> dict[str, Any]:
    try:
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def _is_token_expired(expires_at: Any) -> bool:
    if expires_at in (None, ""):
        return False
    try:
        if isinstance(expires_at, (int, float)):
            return float(expires_at) <= time.time()
        raw = str(expires_at).strip()
        if not raw:
            return False
        if raw.replace(".", "", 1).isdigit():
            return float(raw) <= time.time()
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() <= time.time()
    except (ValueError, TypeError, OSError, OverflowError):
        return False


def load_aither_config() -> dict[str, Any]:
    """Read ``~/.aither/config.json`` (or ``$AITHER_HOME/config.json``) safely."""
    return _read_json_dict(_aither_dir() / "config.json")


def load_aither_provider_keys() -> dict[str, Any]:
    """Read ``~/.aither/provider_keys.json`` (or ``$AITHER_HOME/provider_keys.json``) safely."""
    return _read_json_dict(_aither_dir() / "provider_keys.json")


def load_tui_env() -> dict[str, str]:
    """Read ``~/.aither/tui/.env`` (or ``$AITHER_HOME/tui/.env``) key-value pairs safely."""
    path = _aither_dir() / "tui" / ".env"
    out: dict[str, str] = {}
    try:
        if not path.is_file():
            return out
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                val = val[1:-1]
            if key and val:
                out[key] = val
    except OSError:
        return {}
    return out


def load_session_bearer() -> str | None:
    """Read ``~/.aither/session-bearer`` if present and non-empty."""
    path = _aither_dir() / "session-bearer"
    try:
        if not path.is_file():
            return None
        val = path.read_text(encoding="utf-8", errors="replace").strip()
        if not val or val == "aither_root_local":
            return None
        return val
    except OSError:
        return None


def _profile_token(prof: dict[str, Any]) -> str | None:
    if _is_token_expired(prof.get("expires_at")):
        return None
    for key in ("access_token", "token", "api_key"):
        val = prof.get(key)
        if isinstance(val, str) and val.strip() and val.strip() != "aither_root_local":
            return val.strip()
    return None


def load_aither_auth_profile() -> dict[str, Any]:
    """Read the active non-expired profile from ``~/.aither/auth.json``.

    Follows Contract §1 profile resolution order:
    ``active_profile`` -> ``portal`` -> ``cloud`` -> ``local`` -> remaining URL-keyed profiles,
    selecting the first profile yielding a valid non-placeholder, non-expired token.
    """
    data = _read_json_dict(_aither_dir() / "auth.json")
    if not data:
        return {}
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        active = str(data.get("active_profile") or "").strip()
        ordered_keys: list[str] = []
        for candidate in (active, "portal", "cloud", "local"):
            if candidate and candidate in profiles and candidate not in ordered_keys:
                ordered_keys.append(candidate)
        for key in profiles:
            if key not in ordered_keys:
                ordered_keys.append(key)

        chosen_key = ""
        chosen: dict[str, Any] | None = None
        for key in ordered_keys:
            prof = profiles.get(key)
            if not isinstance(prof, dict):
                continue
            if _profile_token(prof):
                chosen_key, chosen = key, prof
                break
        if chosen is None and active and isinstance(profiles.get(active), dict):
            chosen_key, chosen = active, profiles[active]
        if chosen is None:
            for key in ordered_keys:
                prof = profiles.get(key)
                if isinstance(prof, dict):
                    chosen_key, chosen = key, prof
                    break
        if chosen is None:
            return {}
        merged = dict(chosen)
        merged.setdefault("active_profile", chosen_key or active)
        if not merged.get("tenant_id") and data.get("active_tenant_id"):
            merged["tenant_id"] = data["active_tenant_id"]
        if _is_token_expired(merged.get("expires_at")):
            for k in ("access_token", "token", "api_key"):
                merged.pop(k, None)
        return merged

    out = dict(data)
    if _is_token_expired(out.get("expires_at")):
        for k in ("access_token", "token", "api_key"):
            out.pop(k, None)
    return out


def _host_matches_domain(host: str, domain: str) -> bool:
    """Return True only when *host* equals *domain* or is a strict subdomain of it."""
    h = (host or "").strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    return bool(h) and (h == d or h.endswith(f".{d}"))


def resolve_auth_token(explicit: str | None = None, *, base_url: str | None = None) -> str | None:
    """Resolve auth bearer across explicit arg, provider env vars, ``~/.aither/``, and ``tui/.env``."""
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()

    host = ""
    if base_url:
        host = (urllib.parse.urlparse(base_url).hostname or "").strip().lower()

    provider_priority: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
    if _host_matches_domain(host, "openrouter.ai"):
        provider_priority.append((("OPENROUTER_API_KEY",), ("openrouter",)))
    elif _host_matches_domain(host, "deepseek.com"):
        provider_priority.append((("DEEPSEEK_API_KEY",), ("deepseek",)))
    elif _host_matches_domain(host, "openai.com"):
        provider_priority.append((("OPENAI_API_KEY",), ("openai",)))
    elif _host_matches_domain(host, "anthropic.com"):
        provider_priority.append((("ANTHROPIC_API_KEY",), ("anthropic",)))
    elif _host_matches_domain(host, "googleapis.com"):
        provider_priority.append((("GEMINI_API_KEY", "GOOGLE_API_KEY"), ("gemini", "google")))

    pkeys = load_aither_provider_keys()
    tui_env = load_tui_env()

    for env_names, pkey_names in provider_priority:
        for env_name in env_names:
            val = (os.environ.get(env_name) or "").strip()
            if val:
                return val
        for pname in (*pkey_names, *env_names):
            val = pkeys.get(pname)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for env_name in env_names:
            val = tui_env.get(env_name, "").strip()
            if val:
                return val

    for env_name in (
        "AITHER_ROUTER_KEY",
        "AITHER_API_KEY",
        "AITHERIUM_API_KEY",
        "AITHER_GATEWAY_KEY",
        "OPENCOPILOT_API_KEY",
    ):
        val = (os.environ.get(env_name) or "").strip()
        if val:
            return val

    auth = load_aither_auth_profile()
    tok = _profile_token(auth) if auth else None
    if tok:
        return tok

    bearer = load_session_bearer()
    if bearer:
        return bearer

    cfg = load_aither_config()
    for key in ("api_key", "token", "access_token"):
        val = cfg.get(key)
        if isinstance(val, str) and val.strip() and val.strip() != "aither_root_local":
            return val.strip()

    fallback_env_keys = (
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    )
    for env_name in fallback_env_keys:
        val = (os.environ.get(env_name) or "").strip()
        if val:
            return val

    for pname in ("openrouter", "deepseek", "gemini", "google", "anthropic", "openai", *fallback_env_keys):
        val = pkeys.get(pname)
        if isinstance(val, str) and val.strip():
            return val.strip()

    for env_name in fallback_env_keys:
        val = tui_env.get(env_name, "").strip()
        if val:
            return val

    return None


def resolve_tenant_and_workspace(
    tenant_id: str | None = None,
    workspace_id: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolve ``(tenant_id, workspace_id)`` from args, env, and ``~/.aither/``."""
    auth = load_aither_auth_profile()
    cfg = load_aither_config()
    user = auth.get("user") if isinstance(auth.get("user"), dict) else {}

    tid_candidates = (
        tenant_id,
        os.environ.get("AITHER_TENANT_ID"),
        auth.get("tenant_id"),
        user.get("tenant_id"),
        cfg.get("tenant_id"),
    )
    wid_candidates = (
        workspace_id,
        os.environ.get("AITHER_WORKSPACE_ID"),
        auth.get("workspace_id"),
        user.get("workspace_id"),
        cfg.get("workspace_id"),
    )
    tid = next((str(v).strip() for v in tid_candidates if isinstance(v, str) and v.strip()), None)
    wid = next((str(v).strip() for v in wid_candidates if isinstance(v, str) and v.strip()), None)
    return tid, wid


def _find_ca_bundle() -> str | None:
    env_bundle = (os.environ.get("AITHER_CA_BUNDLE") or "").strip()
    if env_bundle:
        p = Path(env_bundle).expanduser()
        if p.is_file():
            return str(p)
    dynamic_bundle = _aither_dir() / "aithernet-ca-bundle.pem"
    try:
        if dynamic_bundle.is_file():
            return str(dynamic_bundle)
    except OSError:
        pass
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
            RecursionError,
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


def resolve_cloud_router_url() -> str:
    """Resolve the hosted Aitherium gateway ``/v1`` base URL."""
    env_cloud = (os.environ.get("AITHER_CLOUD_ROUTER_URL") or "").strip()
    if env_cloud:
        return _normalize_v1_base_url(env_cloud)

    auth = load_aither_auth_profile()
    cfg = load_aither_config()
    for candidate in (auth.get("gateway_inference_url"), cfg.get("gateway_inference_url")):
        if isinstance(candidate, str) and candidate.strip():
            norm = _normalize_v1_base_url(candidate)
            if (urllib.parse.urlparse(norm).hostname or "").lower() != "api.aitherium.com":
                return norm

    inf = cfg.get("inference_url")
    if isinstance(inf, str) and inf.strip():
        host = (urllib.parse.urlparse(inf).hostname or "").strip().lower().rstrip(".")
        if _host_matches_domain(host, "aitherium.com") and host != "api.aitherium.com" and not _is_internal_tls_host(host):
            return _normalize_v1_base_url(inf)

    return DEFAULT_CLOUD_ROUTER


def probe_local_openai_port(
    port: int,
    host: str = "127.0.0.1",
    timeout: float = 0.4,
) -> dict[str, Any]:
    """Probe a local OpenAI-compatible CPU/GPU inference port (``/v1/models``, then ``/health``)."""
    clean_host = host.strip() or "127.0.0.1"
    url_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
    base_url = f"http://{url_host}:{port}/v1"
    models_url = f"{base_url}/models"
    api_key = resolve_auth_token(base_url=base_url)
    try:
        status, body = _http_json(models_url, method="GET", api_key=api_key, timeout=timeout)
        if 200 <= status < 300:
            raw_data = body.get("data") if isinstance(body, dict) else None
            models = [
                str(item["id"])
                for item in (raw_data or [])
                if isinstance(item, dict) and item.get("id")
            ]
            return {
                "ok": True,
                "port": port,
                "base_url": base_url,
                "url": models_url,
                "status": status,
                "models": models,
            }
        if status in (404, 405):
            health_url = f"http://{url_host}:{port}/health"
            h_status, _h_body = _http_json(health_url, method="GET", api_key=api_key, timeout=timeout)
            return {
                "ok": 200 <= h_status < 300,
                "port": port,
                "base_url": base_url,
                "url": health_url,
                "status": h_status,
                "models": [],
            }
        return {
            "ok": False,
            "port": port,
            "base_url": base_url,
            "url": models_url,
            "status": status,
            "models": [],
            "error": str(body.get("error") or f"HTTP {status}"),
        }
    except (
        ssl.SSLError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
        ValueError,
    ) as exc:
        return {
            "ok": False,
            "port": port,
            "base_url": base_url,
            "url": models_url,
            "status": 0,
            "models": [],
            "error": str(exc),
        }


def probe_local_endpoints(timeout: float = 0.4) -> list[dict[str, Any]]:
    """Probe :8150 router and standard local CPU/GPU OpenAI-compatible ports."""
    r8150 = probe_router_8150(timeout=timeout)
    r8150.setdefault("port", 8150)
    results: list[dict[str, Any]] = [r8150]
    for port in LOCAL_CPU_PORTS:
        results.append(probe_local_openai_port(port, timeout=timeout))
    return results


def resolve_local_router_url(*, timeout: float = 0.8, fallback_to_cloud: bool = True) -> str:
    """Resolve the best active router/inference ``/v1`` URL out-of-the-box."""
    env_url = (os.environ.get("AITHER_ROUTER_URL") or os.environ.get("OPENCOPILOT_ROUTER_URL") or "").strip()
    if env_url:
        return _normalize_v1_base_url(env_url)

    res = probe_router_8150(timeout=timeout)
    if res.get("ok") and res.get("base_url"):
        return str(res["base_url"]).rstrip("/")

    cfg = load_aither_config()
    inf_url = cfg.get("inference_url")
    inf_norm = _normalize_v1_base_url(inf_url) if isinstance(inf_url, str) and inf_url.strip() else ""
    if inf_norm:
        host = (urllib.parse.urlparse(inf_norm).hostname or "").strip().lower()
        if _is_internal_tls_host(host):
            api_key = resolve_auth_token(base_url=inf_norm)
            probe = probe_endpoint(f"{inf_norm}/models", timeout=min(timeout, 0.5), api_key=api_key)
            if probe.get("ok"):
                return str(probe["url"]).removesuffix("/models").rstrip("/")

    for port in LOCAL_CPU_PORTS:
        ep = probe_local_openai_port(port, timeout=min(timeout, 0.4))
        if ep.get("ok") and ep.get("base_url"):
            return str(ep["base_url"]).rstrip("/")

    if inf_norm:
        host = (urllib.parse.urlparse(inf_norm).hostname or "").strip().lower()
        if not _is_internal_tls_host(host) and host != "api.aitherium.com":
            return inf_norm

    auth = load_aither_auth_profile()
    for cand in (cfg.get("gateway_inference_url"), auth.get("gateway_inference_url")):
        if isinstance(cand, str) and cand.strip():
            norm = _normalize_v1_base_url(cand)
            if (urllib.parse.urlparse(norm).hostname or "").lower() != "api.aitherium.com":
                return norm

    if fallback_to_cloud:
        return resolve_cloud_router_url()
    return DEFAULT_LOCAL_ROUTER


def resolve_router_url(router: str = "local") -> str:
    env_url = (os.environ.get("AITHER_ROUTER_URL") or os.environ.get("OPENCOPILOT_ROUTER_URL") or "").strip()
    if router == "env" and env_url:
        return _normalize_v1_base_url(env_url)
    if router == "aitherium":
        return resolve_cloud_router_url()
    if router.startswith(("http://", "https://")):
        return _normalize_v1_base_url(router)
    if env_url:
        return _normalize_v1_base_url(env_url)
    return _normalize_v1_base_url(resolve_local_router_url())


def resolve_default_model(
    base_url: str | None = None,
    *,
    api_key: str | None = None,
    preset: str | None = None,
    timeout: float = 1.5,
) -> str:
    """Resolve the active default model from preset, env, ``~/.aither/config.json``, or ``/v1/models``."""
    if preset in (
        "byok-starter",
        "balanced",
        "max",
        "fast",
        "hybrid-deepseek",
        "hybrid-neon",
        "hybrid-deepseek-neon",
        "cloud-byok",
    ):
        if not base_url:
            return str(PRESETS[preset]["model"])
        parsed = urllib.parse.urlparse(base_url)
        host = (parsed.hostname or "").strip().lower()
        if parsed.port == 8150 or _host_matches_domain(host, "aitherium.com") or (
            preset in ("hybrid-deepseek", "cloud-byok", "byok-starter") and _host_matches_domain(host, "deepseek.com")
        ) or (
            preset in ("hybrid-neon", "cloud-byok", "byok-starter") and _host_matches_domain(host, "googleapis.com")
        ):
            return str(PRESETS[preset]["model"])

    for env_name in ("AITHER_DEFAULT_MODEL", "AITHER_MODEL"):
        val = (os.environ.get(env_name) or "").strip()
        if val:
            return val

    cfg = load_aither_config()
    for key in ("inference_model", "model", "default_model"):
        val = cfg.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    if base_url:
        norm = _normalize_v1_base_url(base_url)
        tok = api_key if api_key is not None else resolve_auth_token(base_url=norm)
        try:
            status, body = _http_json(f"{norm}/models", method="GET", api_key=tok, timeout=timeout)
            if 200 <= status < 300 and isinstance(body, dict):
                data = body.get("data")
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and item.get("id") and item.get("accessible") is not False:
                            return str(item["id"])
        except (
            ssl.SSLError,
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ):
            pass

    if preset in PRESETS:
        return str(PRESETS[preset]["model"])
    return DEFAULT_LOCAL_MODEL


def render_client_config(
    client: str = "awdk",
    preset: str = "balanced",
    router: str = "local",
    *,
    fast_model: str | None = None,
    architect_model: str | None = None,
    builder_model: str | None = None,
    closer_model: str | None = None,
    allow_cloud_egress: bool | None = None,
) -> dict[str, str]:
    """Generate a ready-to-use configuration snippet for the requested coding harness."""
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset '{preset}'. Choose one of: {', '.join(PRESETS)}")

    p = PRESETS[preset]
    base_url = resolve_cloud_router_url() if router == "aitherium" else resolve_router_url(router)
    fusion_url = f"{base_url}/fusion"
    model_id = resolve_default_model(base_url=base_url, preset=preset, timeout=0.6)

    eff_fast = (fast_model or "").strip() or (str(p["fast_model"]) if p.get("fast_model") else "")
    eff_arch = (architect_model or "").strip() or (str(p["architect_model"]) if p.get("architect_model") else "")
    eff_builder = (builder_model or "").strip() or (str(p["builder_model"]) if p.get("builder_model") else "")
    eff_closer = (closer_model or "").strip() or (str(p["closer_model"]) if p.get("closer_model") else "")
    eff_egress = allow_cloud_egress if allow_cloud_egress is not None else p.get("allow_cloud_egress")

    tier_payload: dict[str, Any] = {}
    if eff_fast:
        tier_payload["tier0_fast_model"] = eff_fast
    if eff_arch:
        tier_payload["tier0_architect_model"] = eff_arch
    if eff_builder:
        tier_payload["tier1_builder_model"] = eff_builder
    if eff_closer:
        tier_payload["tier2_closer_model"] = eff_closer
    if eff_egress is not None:
        tier_payload["allow_cloud_egress"] = bool(eff_egress)

    if client == "claude_code":
        policy_body = json.dumps(
            {
                "preset": preset,
                "max_task_cost_usd": p["max_task_cost_usd"],
                "max_task_usd": p["max_task_cost_usd"],
                **tier_payload,
            },
            separators=(",", ":"),
        )
        snippet = "\n".join(
            [
                f"# Route Claude Code through OpenCopilot + Aither Router ({p['label']})",
                f'export ANTHROPIC_BASE_URL="{base_url.removesuffix("/v1")}"',
                'export ANTHROPIC_AUTH_TOKEN="${AITHER_ROUTER_KEY:-local-sovereign}"',
                f'export ANTHROPIC_MODEL="{model_id}"',
                f'curl -sS -X PUT "{fusion_url}/policy" \\',
                '  -H "Content-Type: application/json" \\',
                '  -H "Authorization: Bearer ${AITHER_ROUTER_KEY:-local-sovereign}" \\',
                f"  -d '{policy_body}'",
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
        cursor_obj: dict[str, Any] = {
            "provider": "openai-compatible",
            "apiBase": base_url,
            "model": model_id,
            "apiKey": "${AITHER_ROUTER_KEY}",
            "fusionPreset": preset,
            "maxTaskCostUsd": p["max_task_cost_usd"],
            "openawMcp": OPENAW_MCP_URL,
        }
        if tier_payload:
            cursor_obj["fusionTiers"] = tier_payload
        snippet = json.dumps(cursor_obj, indent=2)
        return {"client": client, "filename": "Cursor / Cline / Continue", "snippet": snippet}

    if client == "openaw_mcp":
        auth = load_aither_auth_profile()
        cfg = load_aither_config()
        mcp_url = (
            str(auth.get("mcp_url") or cfg.get("mcp_url") or "").strip()
            or ("https://mcp.aitherium.com/mcp" if router == "aitherium" else OPENAW_MCP_URL)
        )
        if mcp_url == "https://mcp.aitherium.com":
            mcp_url = "https://mcp.aitherium.com/mcp"
        snippet = json.dumps(
            {
                "mcpServers": {
                    "openaw": {
                        "url": mcp_url,
                        "transport": "streamable-http",
                    }
                }
            },
            indent=2,
        )
        return {"client": client, "filename": "mcp_config.json", "snippet": snippet}

    if client == "discord":
        lines = [
            "# Discord (awdiscord Fusion plugin)",
            "/fusion_presets",
            f"/fusion_set_preset preset:{preset} max_task_cost_usd:{p['max_task_cost_usd']}",
            "/fusion_policy",
            "/fusion_usage",
        ]
        snippet = "\n".join(lines)
        return {"client": client, "filename": "Discord slash commands", "snippet": snippet}

    if client == "awdk":
        if preset == "hybrid-deepseek":
            byok_line = "adk keys set deepseek <key>"
        elif preset == "hybrid-neon":
            byok_line = "adk keys set google <key>"
        elif preset in ("hybrid-deepseek-neon", "cloud-byok"):
            byok_line = "adk keys set deepseek <key> && adk keys set google <key>"
        elif preset == "byok-starter":
            byok_line = "adk keys set deepseek <key>  # or: openai, anthropic, google, openrouter"
        elif p["requires_byok"]:
            byok_line = "adk secret set OPENROUTER_API_KEY --stdin"
        else:
            byok_line = "# Local-only preset — no cloud key required"
        tier_flags: list[str] = []
        if fast_model:
            tier_flags.append(f"--fast {fast_model}")
        if architect_model:
            tier_flags.append(f"--architect {architect_model}")
        if builder_model:
            tier_flags.append(f"--builder {builder_model}")
        if closer_model:
            tier_flags.append(f"--closer {closer_model}")
        if allow_cloud_egress is True:
            tier_flags.append("--allow-cloud")
        elif allow_cloud_egress is False:
            tier_flags.append("--no-cloud")
        awdk_lines = [
            "# Install awdk & sign in via openAW / Aitherium device flow",
            "pip install awdk && adk login",
            byok_line,
            f'export AITHER_ROUTER_URL="{base_url}"',
            f'export AITHER_FUSION_PRESET="{preset}"',
        ]
        if tier_flags:
            awdk_lines.append(f"adk fusion configure --preset {preset} {' '.join(tier_flags)}")
        awdk_lines.append(f'adk fusion run --preset {preset} "Fix the failing tests and verify with pytest"')
        snippet = "\n".join(awdk_lines)
        return {"client": client, "filename": "shell (awdk CLI)", "snippet": snippet}

    if client == "awsh":
        awsh_lines = [
            f'export AITHER_ROUTER_URL="{base_url}"',
            f'export AITHER_FUSION_PRESET="{preset}"',
            'export AITHER_COGNITIVE_BRICKS="awpredict,awm,awgraph,awrepl,awrecurse,awgit,awrise,microsec,awneuron,awmodel,awharness,awengine,awseal,awsettings,awrouter"',
            "awsh --toolsets aitheros,aw_stack",
        ]
        snippet = "\n".join(awsh_lines)
        return {"client": client, "filename": "shell (awsh TUI)", "snippet": snippet}

    raise ValueError(f"Unsupported client '{client}'")


def _http_json(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    api_key: str | None = None,
    timeout: float = 8.0,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "User-Agent": f"openaw-copilot/{__version__}"}
    if extra_headers:
        for k, v in extra_headers.items():
            if v:
                headers[k] = v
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
        except (ValueError, RecursionError):
            body = {"error": raw[:300]}
        return exc.code, body


def set_router_policy(
    target: RouterTarget,
    preset: str,
    max_task_cost_usd: float | None = None,
    tenant_id: str | None = None,
    workspace_id: str | None = None,
    *,
    fast_model: str | None = None,
    architect_model: str | None = None,
    builder_model: str | None = None,
    closer_model: str | None = None,
    allow_cloud_egress: bool | None = None,
) -> tuple[int, dict[str, Any]]:
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset '{preset}'")
    preset_cfg = PRESETS[preset]
    cap = preset_cfg["max_task_cost_usd"] if max_task_cost_usd is None else float(max_task_cost_usd)
    tid, wid = resolve_tenant_and_workspace(tenant_id, workspace_id)
    body: dict[str, Any] = {
        "preset": preset,
        "apply_preset_defaults": True,
        "max_task_cost_usd": cap,
        "max_task_usd": cap,
    }
    eff_fast = (fast_model or "").strip() or (str(preset_cfg["fast_model"]) if preset_cfg.get("fast_model") else "")
    eff_arch = (architect_model or "").strip() or (str(preset_cfg["architect_model"]) if preset_cfg.get("architect_model") else "")
    eff_builder = (builder_model or "").strip() or (str(preset_cfg["builder_model"]) if preset_cfg.get("builder_model") else "")
    eff_closer = (closer_model or "").strip() or (str(preset_cfg["closer_model"]) if preset_cfg.get("closer_model") else "")
    eff_egress = allow_cloud_egress if allow_cloud_egress is not None else preset_cfg.get("allow_cloud_egress")

    if eff_fast:
        body["tier0_fast_model"] = eff_fast
    if eff_arch:
        body["tier0_architect_model"] = eff_arch
    if eff_builder:
        body["tier1_builder_model"] = eff_builder
    if eff_closer:
        body["tier2_closer_model"] = eff_closer
    if eff_egress is not None:
        body["allow_cloud_egress"] = bool(eff_egress)

    extra_headers: dict[str, str] = {}
    if tid:
        body["tenant_id"] = tid
        extra_headers["X-Aither-Tenant"] = tid
    if wid:
        body["workspace_id"] = wid
        extra_headers["X-Aither-Workspace"] = wid
    api_key = target.api_key if target.api_key is not None else resolve_auth_token(base_url=target.base_url)
    try:
        return _http_json(
            f"{target.fusion_base_url}/policy",
            method="PUT",
            payload=body,
            api_key=api_key,
            extra_headers=extra_headers or None,
        )
    except (
        ssl.SSLError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
        ValueError,
    ) as exc:
        return 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def probe_endpoint(url: str, timeout: float = 5.0, *, api_key: str | None = None) -> dict[str, Any]:
    try:
        status, body = _http_json(url, method="GET", api_key=api_key, timeout=timeout)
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
                status, body = _http_json(alt_url, method="GET", api_key=api_key, timeout=timeout)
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
