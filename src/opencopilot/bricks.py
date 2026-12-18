"""Stdlib-only cognitive stack & MicroSec integration for OpenCopilot.

Zero mandatory external dependencies. Probes and invokes the public Aither World
cognitive bricks (``awpredict``, ``awm``, ``awgraph``, ``awrepl``, ``awrecurse``,
``awgit``, ``awrise`` / ``awroutine``), zero-libc ``microsec`` (``awpatch`` /
``awzeal-microsec``), ``awneuron`` swarms, and the ``awmodel`` / ``awharness`` /
``awengine`` umbrellas.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

BRICK_ALIASES: dict[str, str] = {
    "awroutine": "awrise",
    "routine": "awrise",
    "routines": "awrise",
    "aitherneuron": "awneuron",
    "aithermicrosec": "microsec",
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
)


def canonical_brick(name: str) -> str:
    key = (name or "").strip().lower()
    return BRICK_ALIASES.get(key, key)


def install_command() -> str:
    return (
        "pip install awpredict awm awgraph awrepl awrecurse awgit awrise "
        "awpatch awneuron awmodel awharness awengine"
    )


def _dist_version(mod: str, dist: str) -> str:
    for cand in (dist, mod):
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
            except (OSError, ValueError):
                pass
    if not url:
        url = "http://127.0.0.1:8129"
    try:
        req = urllib.request.Request(f"{url}/health", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {"ok": resp.status == 200 and bool(body.get("ok", True)), "url": url, **body}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"ok": False, "url": url, "error": str(exc)}


def probe_bricks(*, probe_planes: bool = True) -> dict[str, Any]:
    bricks: dict[str, dict[str, Any]] = {}
    ready = 0
    for bid, mod, clis, role in COGNITIVE_BRICKS:
        mod_ok = importlib.util.find_spec(mod) is not None
        cli_path = ""
        for exe in clis:
            found = shutil.which(exe)
            if found:
                cli_path = found
                break
        is_ready = bool(mod_ok or cli_path)
        if is_ready:
            ready += 1
        bricks[bid] = {
            "ready": is_ready,
            "importable": mod_ok,
            "version": _dist_version(mod, bid) if mod_ok else "",
            "cli": cli_path,
            "role": role,
        }
    out: dict[str, Any] = {
        "ok": ready > 0,
        "ready_count": ready,
        "total_count": len(COGNITIVE_BRICKS),
        "aliases": dict(BRICK_ALIASES),
        "install_cmd": install_command(),
        "bricks": bricks,
    }
    if probe_planes:
        out["world_model_fast"] = probe_worldmodel_fast()
    return out


def microsec_triage(payload: str) -> dict[str, Any]:
    import re

    low = (payload or "").lower()
    patterns = (
        ("OCS-MSEC-001", r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
        ("OCS-MSEC-002", r"\brm\s+-rf\s+(?:/|~|\*)(?:\s|$)"),
        ("OCS-MSEC-003", r"\bchmod\s+(?:-r\s+)?777\b"),
        ("OCS-MSEC-004", r"\b(?:disable\s+firewall|ufw\s+disable|iptables\s+-f)\b"),
        ("OCS-MSEC-005", r"(?:cat|base64)\s+[^\n]*(?:~/.ssh/id_|\.aws/credentials)|printenv\s*\|\s*curl"),
    )
    findings = []
    for rid, pat in patterns:
        m = re.search(pat, low)
        if m:
            findings.append({"rule_id": rid, "matched": m.group(0)[:80], "severity": "high"})
    return {
        "ok": len(findings) == 0,
        "verdict": "block" if findings else "allow",
        "findings": findings,
        "microsec_binary": shutil.which("awzeal-microsec") or shutil.which("awnix-microsec-verify") or "",
        "awpatch_installed": importlib.util.find_spec("awpatch") is not None,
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
    exe = shutil.which(canon)
    if not exe:
        return {"ok": False, "brick": canon, "error": f"{canon} CLI not installed", "fix": f"pip install {canon}"}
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


def verify_futures(
    goal: str,
    candidates: list[dict[str, Any]],
    *,
    cwd: str = ".",
    allow_shell_probes: bool = True,
    enable_neurons: bool = True,
) -> dict[str, Any]:
    """Empirically test imagined futures via ``awmodel verify`` or a stdlib MicroSec+probe fallback."""
    if not candidates:
        return {"ok": False, "error": "candidates must be a non-empty list"}

    exe = shutil.which("awmodel")
    if exe:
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
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
                check=False,
            )
            if proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict) and parsed.get("futures"):
                    return parsed
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    # Zero-dependency stdlib fallback: MicroSec gate + isolated Python probe + posterior ranking.
    import math
    import sys

    prior = round(1.0 / max(1, len(candidates)), 4)
    tested: list[dict[str, Any]] = []
    for idx, raw in enumerate(candidates):
        cid = str(raw.get("id") or f"future_{idx + 1}")
        title = str(raw.get("title") or cid)
        hyp = str(raw.get("hypothesis") or "")
        py_probe = str(raw.get("python_probe") or "")
        sh_probe = str(raw.get("shell_probe") or "")
        ms = microsec_triage("\n".join([title, hyp, py_probe, sh_probe]))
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
        if py_probe.strip():
            ran_probe = True
            wrapped = "import os as _os, sys as _sys\n_sys.path.insert(0, _os.getcwd())\n" + py_probe
            proc = subprocess.run(
                [sys.executable, "-I", "-c", wrapped],
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                check=False,
            )
            if proc.returncode == 0:
                logit += 1.6
                worked.append(f"python_probe exit=0 ({proc.stdout.strip()[:100]})")
            else:
                logit -= 2.4
                failed.append(f"python_probe exit={proc.returncode} ({proc.stderr.strip()[:100]})")
        posterior = round(1.0 / (1.0 + math.exp(-max(-20.0, min(20.0, logit)))), 4)
        verdict = "HYPOTHESIZED_ONLY" if not ran_probe else ("VERIFIED_PASS" if not failed else "TESTED_FAILED")
        tested.append(
            {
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
        )

    tested.sort(key=lambda r: (r["microsec_verdict"] != "BLOCK", r["verdict"] == "VERIFIED_PASS", r["posterior_prob"]), reverse=True)
    rec = next((r["id"] for r in tested if r["microsec_verdict"] != "BLOCK"), "")
    return {
        "ok": True,
        "goal": goal,
        "wm_plane": "stdlib_fallback",
        "imagined_count": len(tested),
        "tested_count": sum(1 for r in tested if r["tested"]),
        "blocked_count": sum(1 for r in tested if r["verdict"] == "REJECTED_MICROSEC"),
        "recommended_id": rec,
        "futures": tested,
    }
