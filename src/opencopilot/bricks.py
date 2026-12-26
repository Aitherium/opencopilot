"""Stdlib-only cognitive stack & MicroSec integration for OpenCopilot.

Zero mandatory external dependencies. Probes and invokes the public Aither World
cognitive bricks (``awpredict``, ``awm``, ``awgraph``, ``awrepl``, ``awrecurse``,
``awgit``, ``awrise`` / ``awroutine``, ``awseal``, ``awsettings``, ``awrouter``),
zero-libc ``microsec`` (``awpatch`` / ``awzeal-microsec``), ``awneuron`` swarms,
and the ``awmodel`` / ``awharness`` / ``awengine`` umbrellas.
"""

from __future__ import annotations

import http.client
import importlib.metadata
import importlib.util
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .client import _ssl_context_for_url, probe_router_8150
from .shield import find_destructive_rm

BRICK_ALIASES: dict[str, str] = {
    "awroutine": "awrise",
    "routine": "awrise",
    "routines": "awrise",
    "aitherneuron": "awneuron",
    "neurons": "awneuron",
    "aithermicrosec": "microsec",
    "awzeal-microsec": "microsec",
    "awpatch": "microsec",
    "aither-router": "awrouter",
    "router": "awrouter",
    "settings": "awsettings",
    "seal": "awseal",
}

#: (id, python_module, cli_candidates, role)
COGNITIVE_BRICKS: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("awpredict", "awpredict", ("awpredict",), "World Models v2 (H/LV/Slot-JEPA & Causal VoI)"),
    ("awm", "awm", ("awm",), "Scoped agent memory and tabular world dynamics"),
    ("awgraph", "awgraph", ("awgraph",), "Call-graph code index and blast-radius analysis"),
    ("awrepl", "awrepl", ("awrepl",), "Persistent stateful Python REPL across tool turns"),
    ("awrecurse", "awrecurse", ("awrecurse",), "Recursive chunked querying for oversized files"),
    ("awgit", "awgit", ("awgit",), "Concurrent-safe semantic VCS, leases, and worktrees"),
    ("awrise", "awrise", ("awrise",), "Scheduled wakes and autonomous routines (awroutine)"),
    ("microsec", "awpatch", ("awzeal-microsec", "awnix-microsec-verify", "awpatch"), "Zero-libc MicroSec security triage and patching"),
    ("awneuron", "awneuron", ("awneuron",), "Parallel auto-firing cognitive neuron swarms"),
    ("awmodel", "awmodel", ("awmodel",), "Unified World Model facade"),
    ("awharness", "awharness", ("awharness",), "Super agent harness umbrella"),
    ("awengine", "awengine", ("awengine",), "Unified World Engine (tick, continuity, dream)"),
    ("awseal", "awseal", ("awseal",), "Ed25519 signing, verification, and receipt attestation"),
    ("awsettings", "awsettings", ("awsettings",), "Typed configuration and settings registry"),
    ("awrouter", "awrouter", ("awrouter", "aither-router"), "Local-first multi-model router and Fusion policy server"),
)

_PYPI_PUBLISHED_BRICKS: frozenset[str] = frozenset(
    {
        "awpredict",
        "awm",
        "awgraph",
        "awrepl",
        "awrecurse",
        "awgit",
        "awrise",
        "awneuron",
        "awmodel",
        "awseal",
        "awsettings",
        "awrouter",
    }
)

COGNITIVE_BRICK_SPECS: list[dict[str, Any]] = [
    {
        "id": bid,
        "module": mod,
        "clis": list(clis),
        "role": role,
        "pypi_published": bid in _PYPI_PUBLISHED_BRICKS,
        "optional": bid not in _PYPI_PUBLISHED_BRICKS,
        "pip_dist": bid if bid in _PYPI_PUBLISHED_BRICKS else "",
    }
    for bid, mod, clis, role in COGNITIVE_BRICKS
]

BRICK_METADATA: dict[str, dict[str, Any]] = {spec["id"]: dict(spec) for spec in COGNITIVE_BRICK_SPECS}


def canonical_brick(name: str) -> str:
    key = (name or "").strip().lower()
    return BRICK_ALIASES.get(key, key)


def install_command(*, include_optional: bool = False) -> str:
    if include_optional:
        pkgs = [spec["pip_dist"] or spec["module"] for spec in COGNITIVE_BRICK_SPECS]
    else:
        pkgs = [spec["pip_dist"] for spec in COGNITIVE_BRICK_SPECS if spec["pypi_published"] and spec["pip_dist"]]
    return f"pip install {' '.join(pkgs)}"


def install_plan() -> dict[str, Any]:
    pypi_pkgs = [spec["pip_dist"] for spec in COGNITIVE_BRICK_SPECS if spec["pypi_published"] and spec["pip_dist"]]
    optional_bricks = [
        {
            "id": spec["id"],
            "module": spec["module"],
            "clis": list(spec["clis"]),
            "role": spec["role"],
        }
        for spec in COGNITIVE_BRICK_SPECS
        if not spec["pypi_published"]
    ]
    return {
        "ok": True,
        "install_cmd": install_command(include_optional=False),
        "pypi_packages": pypi_pkgs,
        "optional_monorepo_bricks": optional_bricks,
        "note": (
            "Optional monorepo bricks (microsec/awpatch, awharness, awengine) "
            "are not published on PyPI and are installed from the AitherOS monorepo or native binaries."
        ),
    }


def _user_home() -> Path:
    override = (os.environ.get("AITHER_HOME_OVERRIDE") or "").strip()
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        up = (os.environ.get("USERPROFILE") or "").strip()
        if up:
            return Path(up).expanduser()
    return Path.home()


def _known_tool_bin_dirs() -> list[Path]:
    home = _user_home()
    dirs: list[Path] = []
    local_bin = home / ".local" / "bin"
    if local_bin.is_dir():
        dirs.append(local_bin)
    uv_tools = home / ".local" / "share" / "uv" / "tools"
    if uv_tools.is_dir():
        bin_sub = "Scripts" if os.name == "nt" else "bin"
        for tool_dir in sorted(uv_tools.iterdir()):
            bdir = tool_dir / bin_sub
            if bdir.is_dir():
                dirs.append(bdir)
    return dirs


def _locate_exe(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    extra_dirs = _known_tool_bin_dirs()
    if not extra_dirs:
        return ""
    try:
        return shutil.which(name, path=os.pathsep.join(str(d) for d in extra_dirs)) or ""
    except TypeError:
        return ""


def _uv_tool_dist_version(cli_path: str, mod: str, dist: str) -> str:
    """Best-effort version from a uv-tool venv's dist-info METADATA (zero subprocesses)."""
    import re

    targets = {
        re.sub(r"[-_.]+", "-", c.strip().lower())
        for c in (dist, mod)
        if c and c.strip()
    }
    if not targets:
        return ""
    roots: list[Path] = []
    for p in (Path(cli_path), Path(cli_path).resolve()):
        if p.parent.name in ("bin", "Scripts") and p.parent.parent not in roots:
            roots.append(p.parent.parent)
    uv_tools = _user_home() / ".local" / "share" / "uv" / "tools"
    for cand in (dist, mod):
        if cand:
            td = uv_tools / cand
            if td.is_dir() and td not in roots:
                roots.append(td)

    for root in roots:
        site_dirs: list[Path] = []
        for lib_name in ("lib", "lib64", "Lib"):
            lib_dir = root / lib_name
            if not lib_dir.is_dir():
                continue
            sp = lib_dir / "site-packages"
            if sp.is_dir():
                site_dirs.append(sp)
            for pydir in sorted(lib_dir.glob("python*")):
                sp2 = pydir / "site-packages"
                if sp2.is_dir():
                    site_dirs.append(sp2)
        for sp in site_dirs:
            for meta_file in sorted(sp.glob("*.dist-info/METADATA")):
                try:
                    raw = meta_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                pkg_name = ""
                ver = ""
                for line in raw.splitlines():
                    if not line.strip():
                        break
                    if line.startswith("Name:"):
                        pkg_name = re.sub(r"[-_.]+", "-", line.split(":", 1)[1].strip().lower())
                    elif line.startswith("Version:"):
                        ver = line.split(":", 1)[1].strip()
                if pkg_name in targets and ver:
                    return ver
    return ""


def _find_spec_safe(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def _dist_version(mod: str, dist: str) -> str:
    for cand in (dist, mod):
        if not cand:
            continue
        try:
            return importlib.metadata.version(cand)
        except importlib.metadata.PackageNotFoundError:
            continue
    return ""


def probe_worldmodel_fast(timeout_s: float = 0.8) -> dict[str, Any]:
    url = (os.environ.get("AITHER_WM_FAST_URL") or "").strip().rstrip("/")
    if not url:
        cfg = Path.home() / ".aither" / "world-model.json"
        if cfg.is_file():
            try:
                parsed = json.loads(cfg.read_text(encoding="utf-8"))
                if isinstance(parsed, dict) and parsed.get("fast_url"):
                    url = str(parsed["fast_url"]).strip().rstrip("/")
            except (OSError, ValueError, RecursionError):
                pass
    if not url:
        url = "http://127.0.0.1:8129"
    health_url = f"{url}/health"
    try:
        req = urllib.request.Request(health_url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout_s, context=_ssl_context_for_url(health_url)) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            if not isinstance(body, dict):
                body = {"raw": body}
            return {"ok": resp.status == 200 and bool(body.get("ok", True)), "url": url, **body}
    except (
        OSError,
        ValueError,
        RecursionError,
        urllib.error.URLError,
        ssl.SSLError,
        http.client.HTTPException,
    ) as exc:
        return {"ok": False, "url": url, "error": str(exc)}


def _probe_awsh_daemon(timeout_s: float = 0.6) -> dict[str, Any]:
    url = (os.environ.get("AITHER_AWSH_URL") or "").strip().rstrip("/") or "http://127.0.0.1:8362"
    health_url = f"{url}/health"
    try:
        req = urllib.request.Request(health_url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout_s, context=_ssl_context_for_url(health_url)) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            body = json.loads(raw) if raw.strip() else {}
            if not isinstance(body, dict):
                body = {"raw": body}
            return {"ok": (200 <= resp.status < 300) and bool(body.get("ok", True)), "url": url, **body}
    except (
        OSError,
        ValueError,
        RecursionError,
        urllib.error.URLError,
        ssl.SSLError,
        http.client.HTTPException,
    ) as exc:
        return {"ok": False, "url": url, "error": str(exc)}


def probe_bricks(*, probe_planes: bool = True) -> dict[str, Any]:
    bricks: dict[str, dict[str, Any]] = {}
    ready = 0
    pypi_ready = 0
    pypi_total = 0
    for spec in COGNITIVE_BRICK_SPECS:
        bid = spec["id"]
        mod = spec["module"]
        clis = spec["clis"]
        role = spec["role"]
        pypi_pub = bool(spec["pypi_published"])
        optional = bool(spec["optional"])
        pip_dist = str(spec["pip_dist"])

        mod_ok = _find_spec_safe(mod)
        cli_path = ""
        for exe in clis:
            found = _locate_exe(exe)
            if found:
                cli_path = found
                break
        is_ready = bool(mod_ok or cli_path)
        if is_ready:
            ready += 1
        if pypi_pub:
            pypi_total += 1
            if is_ready:
                pypi_ready += 1
        version = _dist_version(mod, pip_dist or bid) if mod_ok else ""
        if not version and cli_path:
            version = _uv_tool_dist_version(cli_path, mod, pip_dist or bid)
        bricks[bid] = {
            "ready": is_ready,
            "importable": mod_ok,
            "version": version,
            "cli": cli_path,
            "role": role,
            "pypi_published": pypi_pub,
            "optional": optional,
            "pip_dist": pip_dist,
        }
    out: dict[str, Any] = {
        "ok": ready > 0,
        "ready_count": ready,
        "total_count": len(COGNITIVE_BRICK_SPECS),
        "pypi_ready_count": pypi_ready,
        "pypi_total_count": pypi_total,
        "aliases": dict(BRICK_ALIASES),
        "install_cmd": install_command(),
        "bricks": bricks,
    }
    if probe_planes:
        wm_fast = probe_worldmodel_fast()
        router_plane = probe_router_8150(timeout=0.8)
        awsh_plane = _probe_awsh_daemon(timeout_s=0.6)
        out["world_model_fast"] = wm_fast
        out["planes"] = {
            "awwm_v2_fast": wm_fast,
            "router": router_plane,
            "awsh_daemon": awsh_plane,
        }
    return out


def microsec_triage(payload: str, *, upper_verdict: bool = False) -> dict[str, Any]:
    import re

    raw_payload = "" if payload is None else str(payload)
    low = raw_payload.lower()
    findings: list[dict[str, Any]] = []

    m_pipe = re.search(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", low)
    if m_pipe:
        findings.append({"rule_id": "OCS-MSEC-001", "matched": m_pipe.group(0)[:80], "severity": "high"})

    rm_hit = find_destructive_rm(raw_payload)
    if rm_hit:
        findings.append({"rule_id": "OCS-MSEC-002", "matched": rm_hit[:80], "severity": "high"})

    patterns = (
        ("OCS-MSEC-003", r"\bchmod\s+(?:-r\s+)?777\b"),
        ("OCS-MSEC-004", r"\b(?:disable\s+firewall|ufw\s+disable|iptables\s+-f)\b"),
        ("OCS-MSEC-005", r"(?:cat|base64)\s+[^\n]*(?:~/.ssh/id_|\.aws/credentials)|printenv\s*\|\s*curl"),
    )
    for rid, pat in patterns:
        m = re.search(pat, low)
        if m:
            findings.append({"rule_id": rid, "matched": m.group(0)[:80], "severity": "high"})
    raw_verdict = "block" if findings else "allow"
    return {
        "ok": len(findings) == 0,
        "tool": "microsec",
        "verdict": raw_verdict.upper() if upper_verdict else raw_verdict,
        "findings": findings,
        "microsec_binary": _locate_exe("awzeal-microsec") or _locate_exe("awnix-microsec-verify"),
        "awpatch_installed": _find_spec_safe("awpatch"),
    }


def run_brick(brick: str, action: str = "status", target: str = "") -> dict[str, Any]:
    canon = canonical_brick(brick)
    if canon == "microsec":
        return microsec_triage(target) if action == "triage" else {
            "ok": True,
            "brick": "microsec",
            **microsec_triage(""),
        }
    if canon == "awpredict" and action in ("status", "health"):
        return probe_worldmodel_fast()
    meta = BRICK_METADATA.get(canon)
    cli_candidates = tuple(meta["clis"]) if meta else (canon,)
    exe = ""
    for cand in cli_candidates:
        found = _locate_exe(cand)
        if found:
            exe = found
            break
    if not exe:
        if meta and not meta["pypi_published"]:
            fix_hint = (
                f"{canon} is an optional monorepo brick (not published on PyPI); "
                f"install from the AitherOS monorepo or ensure {cli_candidates[0]} is on PATH"
            )
        else:
            dist = meta["pip_dist"] if (meta and meta.get("pip_dist")) else canon
            fix_hint = f"pip install {dist}"
        return {"ok": False, "brick": canon, "error": f"{canon} CLI not installed", "fix": fix_hint}
    argv = [exe, action] + ([target] if target else [])
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
        return {
            "ok": proc.returncode == 0,
            "brick": canon,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip()[:2000],
            "stderr": proc.stderr.strip()[:600],
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "brick": canon, "error": str(exc)}


_SANDBOX_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", "dist", "build"})

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_RED = "\033[31m"
_ANSI_GREEN = "\033[32m"
_ANSI_YELLOW = "\033[33m"
_ANSI_CYAN = "\033[36m"
_ANSI_MAGENTA = "\033[35m"


def _paint(text: str, *codes: str, use_ansi: bool) -> str:
    if not use_ansi or not codes:
        return text
    return f"{''.join(codes)}{text}{_ANSI_RESET}"


def _prob_bar(prob: float, width: int = 6) -> str:
    clamped = max(0.0, min(1.0, float(prob)))
    filled = round(clamped * width)
    return ("█" * filled) + ("░" * (width - filled))


def _to_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _short_items(items: Any, limit: int = 3, max_chars: int = 120) -> list[str]:
    if not isinstance(items, (list, tuple)):
        return []
    out: list[str] = []
    for raw in items[:limit]:
        s = str(raw).strip()
        if not s:
            continue
        if len(s) > max_chars:
            s = s[: max_chars - 1] + "…"
        out.append(s)
    return out


def _render_tree_node(
    node: dict[str, Any],
    *,
    prefix: str,
    is_last: bool,
    recommended_ids: set[str],
    use_ansi: bool,
    lines: list[str],
) -> None:
    connector = "└── " if is_last else "├── "
    child_prefix = prefix + ("    " if is_last else "│   ")

    nid = str(node.get("id") or node.get("future_id") or "future")
    title = str(node.get("title") or "").strip()
    verdict = str(node.get("verdict") or "HYPOTHESIZED_ONLY").strip().upper()
    microsec = str(node.get("microsec_verdict") or "").strip().upper()
    is_blocked = verdict == "REJECTED_MICROSEC" or microsec == "BLOCK"
    is_pruned_voi = verdict == "PRUNED_LOW_VOI"
    is_pass = verdict == "VERIFIED_PASS"
    is_failed = verdict in ("TESTED_FAILED", "FAILED", "ERROR")
    is_winner = nid in recommended_ids and not is_blocked and not is_pruned_voi

    if is_blocked:
        badge = _paint("[BLOCK]", _ANSI_BOLD, _ANSI_RED, use_ansi=use_ansi) + " " + _paint("REJECTED_MICROSEC", _ANSI_RED, use_ansi=use_ansi)
    elif is_pruned_voi:
        badge = _paint("PRUNED_LOW_VOI", _ANSI_DIM, _ANSI_YELLOW, use_ansi=use_ansi)
    elif is_pass:
        badge = _paint("VERIFIED_PASS", _ANSI_BOLD, _ANSI_GREEN, use_ansi=use_ansi)
        if is_winner:
            badge += " " + _paint("★ WINNER", _ANSI_BOLD, _ANSI_GREEN, use_ansi=use_ansi)
    elif is_failed:
        badge = _paint("TESTED_FAILED", _ANSI_YELLOW, use_ansi=use_ansi)
    else:
        badge = _paint(verdict, _ANSI_CYAN, use_ansi=use_ansi)

    prior = _to_float(node.get("prior_prob"))
    posterior = _to_float(node.get("posterior_prob"))
    voi = _to_float(node.get("voi_score") if node.get("voi_score") is not None else node.get("voi"))

    prob_seg = ""
    if prior is not None or posterior is not None:
        p0 = prior if prior is not None else 0.0
        p1 = posterior if posterior is not None else p0
        bar = _prob_bar(p1)
        bar_color = _ANSI_GREEN if is_pass else (_ANSI_RED if is_blocked else (_ANSI_DIM if is_pruned_voi else _ANSI_CYAN))
        prob_seg = f" {_paint(bar, bar_color, use_ansi=use_ansi)} {p0:.2f}→{p1:.2f} ({p1 - p0:+.2f})"
    if voi is not None:
        prob_seg += f" voi={voi:.2f}"

    cache_seg = ""
    if node.get("cache_hit"):
        cache_seg = " " + _paint("⚡ cached", _ANSI_BOLD, _ANSI_MAGENTA, use_ansi=use_ansi)

    label = _paint(nid, _ANSI_BOLD, use_ansi=use_ansi)
    if title and title != nid:
        label += f" ({title[:60]})"
    lines.append(f"{prefix}{connector}{label} {badge}{prob_seg}{cache_seg}")

    worked = _short_items(node.get("what_worked"))
    failed = _short_items(node.get("what_failed"))
    if worked:
        lines.append(f"{child_prefix}{_paint('+', _ANSI_GREEN, use_ansi=use_ansi)} worked: {'; '.join(worked)}")
    if failed:
        lines.append(f"{child_prefix}{_paint('-', _ANSI_RED, use_ansi=use_ansi)} failed: {'; '.join(failed)}")

    children = node.get("children")
    if isinstance(children, list) and children:
        dict_children = [c for c in children if isinstance(c, dict)]
        for idx, child in enumerate(dict_children):
            _render_tree_node(
                child,
                prefix=child_prefix,
                is_last=idx == len(dict_children) - 1,
                recommended_ids=recommended_ids,
                use_ansi=use_ansi,
                lines=lines,
            )


def render_pruning_tree(
    dossier: dict[str, Any] | list[dict[str, Any]],
    *,
    ansi: bool | None = False,
    use_ansi: bool | None = None,
) -> str:
    """Render an empirical futures dossier as a clean Unicode/ANSI Branch Pruning Tree."""
    if isinstance(dossier, list):
        dossier = {"futures": [n for n in dossier if isinstance(n, dict)]}
    if not isinstance(dossier, dict):
        return ""

    effective_ansi = use_ansi if use_ansi is not None else ansi
    resolved_ansi = (not bool(os.environ.get("NO_COLOR"))) if effective_ansi is None else bool(effective_ansi)

    goal = str(dossier.get("goal") or "empirical future verification").strip()
    plane = str(dossier.get("wm_plane") or dossier.get("plane") or "local").strip()
    latency = _to_float(dossier.get("latency_ms"))
    rec_id = str(dossier.get("recommended_id") or "").strip()
    rec_path_raw = dossier.get("recommended_path")
    rec_path = [str(x) for x in rec_path_raw] if isinstance(rec_path_raw, list) else []

    recommended_ids: set[str] = set()
    if rec_id:
        recommended_ids.add(rec_id)
    for item in rec_path:
        if item:
            recommended_ids.add(item)

    nodes_raw = (
        dossier.get("tree")
        if isinstance(dossier.get("tree"), list) and dossier.get("tree")
        else dossier.get("futures")
    )
    nodes = [n for n in (nodes_raw or []) if isinstance(n, dict)]

    meta_parts = [f"plane={plane}"]
    if latency is not None:
        meta_parts.append(f"latency={latency:.1f}ms")
    imagined = (
        dossier.get("total_imagined")
        if dossier.get("total_imagined") is not None
        else dossier.get("imagined_count", len(nodes))
    )
    tested = (
        dossier.get("empirically_tested")
        if dossier.get("empirically_tested") is not None
        else dossier.get("tested_count")
    )
    blocked = (
        dossier.get("pruned_microsec")
        if dossier.get("pruned_microsec") is not None
        else dossier.get("blocked_count")
    )
    pruned_voi = dossier.get("pruned_low_voi")
    meta_parts.append(f"imagined={imagined}")
    if tested is not None:
        meta_parts.append(f"tested={tested}")
    if blocked:
        meta_parts.append(f"blocked={blocked}")
    if pruned_voi:
        meta_parts.append(f"pruned_voi={pruned_voi}")

    header_badge = ""
    if dossier.get("cache_hit") or any(bool(n.get("cache_hit")) for n in nodes):
        header_badge = " " + _paint("⚡ cached", _ANSI_BOLD, _ANSI_MAGENTA, use_ansi=resolved_ansi)

    lines = [
        f"{_paint('Future Pruning Tree', _ANSI_BOLD, _ANSI_CYAN, use_ansi=resolved_ansi)} — {goal}{header_badge}",
        _paint("  " + " | ".join(meta_parts), _ANSI_DIM, use_ansi=resolved_ansi),
    ]
    for idx, node in enumerate(nodes):
        _render_tree_node(
            node,
            prefix="  ",
            is_last=idx == len(nodes) - 1,
            recommended_ids=recommended_ids,
            use_ansi=resolved_ansi,
            lines=lines,
        )
    if rec_path:
        lines.append(f"  {_paint('Winner path:', _ANSI_BOLD, _ANSI_GREEN, use_ansi=resolved_ansi)} {' → '.join(rec_path)}")
    elif rec_id:
        lines.append(f"  {_paint('Winner:', _ANSI_BOLD, _ANSI_GREEN, use_ansi=resolved_ansi)} {rec_id}")
    return "\n".join(lines)


def render_future_pruning_tree(
    dossier: dict[str, Any] | list[dict[str, Any]],
    *,
    use_ansi: bool | None = None,
    ansi: bool | None = None,
) -> str:
    """Alias for ``render_pruning_tree`` honoring ``NO_COLOR`` by default."""
    return render_pruning_tree(dossier, ansi=ansi, use_ansi=use_ansi)


def _copy_workspace_bounded(src_root: Path, dst_root: Path, *, max_files: int = 400, max_bytes: int = 16 * 1024 * 1024) -> None:
    if not src_root.is_dir():
        return
    src_resolved = src_root.resolve()
    copied_files = 0
    copied_bytes = 0
    for root, dirs, files in os.walk(src_resolved, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _SANDBOX_SKIP_DIRS]
        rel_dir = Path(root).relative_to(src_resolved)
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in files:
            if copied_files >= max_files:
                return
            src_file = Path(root) / fname
            if src_file.is_symlink():
                continue
            try:
                size = src_file.stat().st_size
            except OSError:
                continue
            if copied_bytes + size > max_bytes:
                continue
            try:
                shutil.copy2(src_file, target_dir / fname)
            except OSError:
                continue
            copied_files += 1
            copied_bytes += size


def _apply_sandbox_file_edits(sandbox_root: Path, file_edits: dict[str, Any]) -> tuple[bool, list[str]]:
    root_resolved = sandbox_root.resolve()
    errors: list[str] = []
    for raw_path, content in file_edits.items():
        rel_str = str(raw_path or "").strip()
        if "\x00" in rel_str:
            errors.append(f"Rejected unsafe NUL byte in file_edit path: {rel_str!r}")
            continue
        if not rel_str or rel_str.startswith(("/", "\\")):
            errors.append(f"Rejected unsafe absolute file_edit path: {rel_str!r}")
            continue
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            errors.append(f"Rejected path traversal in file_edits: {rel_str!r}")
            continue
        try:
            dest = (root_resolved / rel).resolve()
            dest.relative_to(root_resolved)
        except (ValueError, OSError):
            errors.append(f"Rejected escaped or invalid path in file_edits: {rel_str!r}")
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(str(content), encoding="utf-8")
        except (ValueError, OSError) as exc:
            errors.append(f"Failed writing sandbox file_edit {rel_str!r}: {exc}")
    return (len(errors) == 0, errors)


def list_receipts(limit: int = 20) -> dict[str, Any]:
    """List recent signed empirical verification receipts from ``awmodel`` or the local JSONL ledger."""
    try:
        parsed_limit = int(limit)
    except (TypeError, ValueError):
        parsed_limit = 20
    bounded = max(1, min(500, parsed_limit))
    exe = _locate_exe("awmodel")
    if exe:
        try:
            proc = subprocess.run(
                [exe, "receipts", "--limit", str(bounded), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict) and isinstance(parsed.get("receipts"), list):
                    parsed.setdefault("ok", True)
                    parsed.setdefault("count", len(parsed["receipts"]))
                    return parsed
                if isinstance(parsed, list):
                    return {"ok": True, "source": "awmodel", "count": len(parsed), "receipts": parsed}
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            pass

    env_ledger = (os.environ.get("AITHER_RECEIPT_LEDGER") or "").strip()
    ledger_path = Path(env_ledger).expanduser() if env_ledger else (Path.home() / ".aither" / "receipts" / "ledger.jsonl")
    entries: list[dict[str, Any]] = []
    if ledger_path.is_file():
        try:
            for line in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except (ValueError, RecursionError):
                    continue
                if isinstance(obj, dict):
                    entries.append(obj)
        except OSError as exc:
            return {
                "ok": False,
                "source": "ledger",
                "ledger_path": str(ledger_path),
                "error": str(exc),
                "count": 0,
                "receipts": [],
            }
    recent = list(reversed(entries[-bounded:]))
    return {
        "ok": True,
        "source": "ledger",
        "ledger_path": str(ledger_path),
        "count": len(recent),
        "receipts": recent,
    }


def format_receipt_attestation(receipt: dict[str, Any]) -> dict[str, Any]:
    """Format a signed verification receipt into an ``X-Aither-Verified-Receipt`` trailer + Markdown proof block."""
    if not isinstance(receipt, dict):
        return {"ok": False, "error": "receipt must be a dict"}
    tf = receipt.get("tested_future") if isinstance(receipt.get("tested_future"), dict) else {}
    key_full = str(
        receipt.get("key")
        or receipt.get("receipt_key")
        or receipt.get("id")
        or receipt.get("future_id")
        or "unknown"
    ).strip()
    receipt_id = key_full[:16]
    sig_full = str(receipt.get("signature") or receipt.get("receipt_signature") or "").strip()
    sig_prefix = sig_full[:16] if sig_full else "unsigned"
    future_id = str(receipt.get("future_id") or tf.get("id") or receipt.get("id") or "unknown").strip()
    verdict = str(receipt.get("verdict") or tf.get("verdict") or "UNKNOWN").strip()
    posterior = _to_float(
        receipt.get("posterior_prob") if receipt.get("posterior_prob") is not None else tf.get("posterior_prob")
    )
    prior = _to_float(receipt.get("prior_prob") if receipt.get("prior_prob") is not None else tf.get("prior_prob"))
    post_val = posterior if posterior is not None else 0.0
    goal = str(receipt.get("goal") or tf.get("title") or "").strip()
    signer = str(receipt.get("signer") or "hmac-sha256").strip()
    created_at = str(receipt.get("created_at") or "").strip()
    sig_valid = receipt.get("signature_valid")

    trailer = f"X-Aither-Verified-Receipt: {receipt_id}:{sig_prefix}"
    winner_trailer = f"X-Aither-Future-Winner: {future_id} (posterior={post_val * 100.0:.1f}%, verdict={verdict})"
    prob_cell = (
        f"`{post_val * 100.0:.1f}%` (prior `{prior * 100.0:.1f}%`)"
        if prior is not None
        else f"`{post_val * 100.0:.1f}%`"
    )

    lines = [
        "### Aither Empirical Verification Attestation",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Goal** | {goal or '—'} |",
        f"| **Future Winner** | `{future_id}` |",
        f"| **Verdict** | `{verdict}` |",
        f"| **Posterior Probability** | {prob_cell} |",
        f"| **Signer** | `{signer}` |",
        f"| **Receipt ID** | `{receipt_id}` |",
        f"| **Signature Prefix** | `{sig_prefix}` |",
    ]
    if created_at:
        lines.append(f"| **Recorded At** | `{created_at}` |")

    worked = _short_items(receipt.get("what_worked") or tf.get("what_worked"), limit=4)
    failed = _short_items(receipt.get("what_failed") or tf.get("what_failed"), limit=4)
    if worked or failed:
        lines.append("")
        if worked:
            lines.append(f"- **What worked:** {'; '.join(worked)}")
        if failed:
            lines.append(f"- **What failed:** {'; '.join(failed)}")

    lines.extend(
        [
            "",
            "```text",
            trailer,
            winner_trailer,
            "```",
        ]
    )
    markdown = "\n".join(lines)
    summary_parts = [
        f"Verified receipt {receipt_id} [{verdict}]",
        f"future={future_id} posterior={post_val * 100.0:.1f}%",
        f"signer={signer}",
    ]
    if goal:
        summary_parts.append(f"goal={goal[:100]}")
    summary = " | ".join(summary_parts) + f"\n{trailer}\n{winner_trailer}"
    return {
        "ok": True,
        "tool": "awmodel",
        "action": "attest",
        "receipt_id": receipt_id,
        "signature_prefix": sig_prefix,
        "signature_valid": sig_valid,
        "future_id": future_id,
        "verdict": verdict,
        "posterior_prob": round(post_val, 4),
        "goal": goal,
        "signer": signer,
        "created_at": created_at,
        "trailer": trailer,
        "trailers": [trailer, winner_trailer],
        "summary": summary,
        "markdown": markdown,
        "receipt": receipt,
    }


def attest_latest_receipt(*, ledger_path: str | Path | None = None) -> dict[str, Any]:
    """Read the latest signed receipt from the JSONL ledger (or ``awmodel``) and format its attestation proof."""
    env_ledger = (os.environ.get("AITHER_RECEIPT_LEDGER") or "").strip()
    if ledger_path is not None:
        lpath = Path(ledger_path).expanduser()
    else:
        lpath = Path(env_ledger).expanduser() if env_ledger else (Path.home() / ".aither" / "receipts" / "ledger.jsonl")

    latest: dict[str, Any] | None = None
    if lpath.is_file():
        try:
            for line in lpath.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except (ValueError, RecursionError):
                    continue
                if isinstance(obj, dict):
                    latest = obj
        except OSError as exc:
            return {"ok": False, "ledger_path": str(lpath), "error": str(exc)}

    if latest is None and ledger_path is None and not env_ledger:
        exe = _locate_exe("awmodel")
        if exe:
            try:
                proc = subprocess.run(
                    [exe, "receipts", "--limit", "1", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    parsed = json.loads(proc.stdout.strip())
                    items = parsed.get("receipts") if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
                    if isinstance(items, list) and items and isinstance(items[0], dict):
                        latest = items[0]
            except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
                pass

    if latest is None:
        return {
            "ok": False,
            "ledger_path": str(lpath),
            "error": f"No signed verification receipts found in {lpath}",
        }

    att = format_receipt_attestation(latest)
    att["ledger_path"] = str(lpath)
    return att


def verify_futures(
    goal: str,
    candidates: list[dict[str, Any]],
    *,
    cwd: str = ".",
    allow_shell_probes: bool = True,
    enable_neurons: bool = True,
    enable_fuzz: bool = False,
    use_cache: bool = True,
    timeout: float = 45.0,
) -> dict[str, Any]:
    """Empirically test imagined futures via ``awmodel verify`` or a stdlib MicroSec+sandbox fallback."""
    if not isinstance(candidates, list) or not candidates:
        return {"ok": False, "error": "candidates must be a non-empty list"}

    all_dict_candidates = all(isinstance(c, dict) for c in candidates)
    exe = _locate_exe("awmodel")
    if exe and all_dict_candidates:
        argv = [
            exe,
            "verify",
            "--goal",
            goal,
            "--candidates-json",
            json.dumps(candidates),
            "--cwd",
            cwd,
            "--json",
        ]
        if not allow_shell_probes:
            argv.append("--no-shell")
        if not enable_neurons:
            argv.append("--no-neurons")
        if enable_fuzz:
            argv.append("--fuzz")
        if not use_cache:
            argv.append("--no-cache")
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict) and parsed.get("futures"):
                    return parsed
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            pass

    # Zero-dependency stdlib fallback: MicroSec gate + isolated universe sandbox + Python probe + posterior ranking.
    import math
    import sys

    prior = round(1.0 / max(1, len(candidates)), 4)
    tested: list[dict[str, Any]] = []
    scrubbed_env = {
        k: v
        for k, v in os.environ.items()
        if not any(s in k.upper() for s in ("API_KEY", "SECRET", "TOKEN", "PASSWORD"))
    }
    scrubbed_env.update(
        {
            "NO_PROXY": "*",
            "HTTP_PROXY": "http://127.0.0.1:0",
            "HTTPS_PROXY": "http://127.0.0.1:0",
        }
    )

    for idx, raw in enumerate(candidates):
        if not isinstance(raw, dict):
            cid = f"future_{idx + 1}"
            tested.append(
                {
                    "id": cid,
                    "title": cid,
                    "verdict": "TESTED_FAILED",
                    "tested": False,
                    "prior_prob": prior,
                    "posterior_prob": 0.0,
                    "microsec_verdict": "ALLOW",
                    "what_worked": [],
                    "what_failed": [f"Invalid candidate entry: expected dict, got {type(raw).__name__}"],
                }
            )
            continue
        cid = str(raw.get("id") or f"future_{idx + 1}")
        title = str(raw.get("title") or cid)
        hyp = str(raw.get("hypothesis") or "")
        py_probe = str(raw.get("python_probe") or "")
        sh_probe = str(raw.get("shell_probe") or "")
        test_cmd = str(raw.get("test_cmd") or "")
        file_edits = raw.get("file_edits") if isinstance(raw.get("file_edits"), dict) else None

        triage_parts = [title, hyp, py_probe, sh_probe, test_cmd]
        if file_edits:
            for rel_p, body in file_edits.items():
                triage_parts.append(str(rel_p))
                triage_parts.append(str(body))
        ms = microsec_triage("\n".join(triage_parts))
        if ms["verdict"] == "block":
            tested.append(
                {
                    "id": cid,
                    "title": title,
                    "verdict": "REJECTED_MICROSEC",
                    "tested": True,
                    "prior_prob": prior,
                    "posterior_prob": 0.0,
                    "microsec_verdict": "BLOCK",
                    "what_worked": [],
                    "what_failed": [f"MicroSec blocked ({f['rule_id']})" for f in ms["findings"]],
                }
            )
            continue

        worked = ["MicroSec=ALLOW"]
        failed: list[str] = []
        logit = math.log(max(1e-4, min(1.0 - 1e-4, prior)) / (1.0 - max(1e-4, min(1.0 - 1e-4, prior))))
        ran_probe = False

        def _run_py_probe(
            exec_cwd: str,
            *,
            _py_probe: str = py_probe,
            _worked: list[str] = worked,
            _failed: list[str] = failed,
        ) -> None:
            nonlocal ran_probe, logit
            if not _py_probe.strip():
                return
            ran_probe = True
            wrapped = "import os as _os, sys as _sys\n_sys.path.insert(0, _os.getcwd())\n" + _py_probe
            probe_timeout = 8 if timeout >= 8 else max(0.1, float(timeout))
            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", wrapped],
                    cwd=exec_cwd,
                    env=scrubbed_env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=probe_timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                logit -= 2.4
                _failed.append(f"python_probe timed out after {exc.timeout}s")
                return
            except (subprocess.SubprocessError, OSError) as exc:
                logit -= 2.4
                _failed.append(f"python_probe error: {exc}")
                return
            if proc.returncode == 0:
                logit += 1.6
                _worked.append(f"python_probe exit=0 ({proc.stdout.strip()[:100]})")
            else:
                logit -= 2.4
                _failed.append(f"python_probe exit={proc.returncode} ({proc.stderr.strip()[:100]})")

        if file_edits:
            with tempfile.TemporaryDirectory(prefix="opencopilot-universe-") as sandbox_dir:
                sandbox_root = Path(sandbox_dir)
                _copy_workspace_bounded(Path(cwd), sandbox_root)
                edits_ok, edit_errs = _apply_sandbox_file_edits(sandbox_root, file_edits)
                if not edits_ok:
                    ran_probe = True
                    logit -= 2.4
                    failed.extend(edit_errs)
                else:
                    worked.append(f"sandbox_file_edits={len(file_edits)}")
                    _run_py_probe(str(sandbox_root))
        else:
            _run_py_probe(cwd)

        posterior = round(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit)))), 4)
        verdict = "HYPOTHESIZED_ONLY" if not ran_probe else ("VERIFIED_PASS" if not failed else "TESTED_FAILED")
        entry: dict[str, Any] = {
            "id": cid,
            "title": title,
            "verdict": verdict,
            "tested": ran_probe,
            "prior_prob": prior,
            "posterior_prob": posterior,
            "microsec_verdict": "ALLOW",
            "what_worked": worked,
            "what_failed": failed,
        }
        if file_edits:
            entry["sandbox_isolated"] = True
        tested.append(entry)

    tested.sort(
        key=lambda r: (r["microsec_verdict"] != "BLOCK", r["verdict"] == "VERIFIED_PASS", r["posterior_prob"]),
        reverse=True,
    )
    rec = next(
        (r["id"] for r in tested if r["microsec_verdict"] != "BLOCK" and r["verdict"] != "TESTED_FAILED"),
        next((r["id"] for r in tested if r["microsec_verdict"] != "BLOCK"), ""),
    )
    winning_edits: dict[str, Any] | None = None
    for raw in candidates:
        if isinstance(raw, dict) and str(raw.get("id") or "") == rec and isinstance(raw.get("file_edits"), dict):
            winner_row = next((r for r in tested if r["id"] == rec and r["verdict"] == "VERIFIED_PASS"), None)
            if winner_row is not None:
                winning_edits = dict(raw["file_edits"])
            break

    dossier: dict[str, Any] = {
        "ok": True,
        "goal": goal,
        "wm_plane": "stdlib_fallback",
        "imagined_count": len(tested),
        "tested_count": sum(1 for r in tested if r["tested"]),
        "blocked_count": sum(1 for r in tested if r["verdict"] == "REJECTED_MICROSEC"),
        "recommended_id": rec,
        "futures": tested,
    }
    if winning_edits is not None:
        dossier["winning_file_edits"] = winning_edits

    winner_entry = next((r for r in tested if r["id"] == rec), tested[0] if tested else None)
    if winner_entry is not None:
        _append_local_fallback_receipt(goal=goal, winner=winner_entry)
    return dossier


def _append_local_fallback_receipt(*, goal: str, winner: dict[str, Any]) -> None:
    """Append an unsigned local verification receipt to the JSONL ledger (best-effort)."""
    import hashlib
    from datetime import datetime, timezone

    env_ledger = (os.environ.get("AITHER_RECEIPT_LEDGER") or "").strip()
    lpath = Path(env_ledger).expanduser() if env_ledger else (Path.home() / ".aither" / "receipts" / "ledger.jsonl")
    created_at = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha256(
        f"{goal}|{winner.get('id', '')}|{winner.get('verdict', '')}|{created_at}".encode("utf-8", errors="replace")
    ).hexdigest()
    record: dict[str, Any] = {
        "key": digest[:32],
        "signature": "",
        "signature_valid": False,
        "signer": "stdlib-local-unsigned",
        "created_at": created_at,
        "goal": goal,
        "future_id": str(winner.get("id") or "unknown"),
        "verdict": str(winner.get("verdict") or "UNKNOWN"),
        "prior_prob": winner.get("prior_prob"),
        "posterior_prob": winner.get("posterior_prob"),
        "what_worked": list(winner.get("what_worked") or []),
        "what_failed": list(winner.get("what_failed") or []),
        "tested_future": dict(winner),
    }
    try:
        lpath.parent.mkdir(parents=True, exist_ok=True)
        with lpath.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        pass
