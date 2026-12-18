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
import tempfile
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


_SANDBOX_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", "dist", "build"})


def _prob_bar(prob: float, width: int = 6) -> str:
    clamped = max(0.0, min(1.0, float(prob)))
    filled = int(round(clamped * width))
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
    is_winner = nid in recommended_ids and not is_blocked and not is_pruned_voi

    if is_blocked:
        badge = "[BLOCK] REJECTED_MICROSEC"
    elif is_pruned_voi:
        badge = "PRUNED_LOW_VOI"
    elif is_pass:
        badge = "VERIFIED_PASS ★ WINNER" if is_winner else "VERIFIED_PASS"
    else:
        badge = verdict

    prior = _to_float(node.get("prior_prob"))
    posterior = _to_float(node.get("posterior_prob"))
    voi = _to_float(node.get("voi_score") if node.get("voi_score") is not None else node.get("voi"))

    prob_seg = ""
    if prior is not None or posterior is not None:
        p0 = prior if prior is not None else 0.0
        p1 = posterior if posterior is not None else p0
        prob_seg = f" {_prob_bar(p1)} {p0:.2f}→{p1:.2f} ({p1 - p0:+.2f})"
    if voi is not None:
        prob_seg += f" voi={voi:.2f}"

    cache_seg = " ⚡ cached" if node.get("cache_hit") else ""
    label = f"{nid} ({title[:60]})" if (title and title != nid) else nid
    lines.append(f"{prefix}{connector}{label} {badge}{prob_seg}{cache_seg}")

    worked = _short_items(node.get("what_worked"))
    failed = _short_items(node.get("what_failed"))
    if worked:
        lines.append(f"{child_prefix}+ worked: {'; '.join(worked)}")
    if failed:
        lines.append(f"{child_prefix}- failed: {'; '.join(failed)}")

    children = node.get("children")
    if isinstance(children, list) and children:
        dict_children = [c for c in children if isinstance(c, dict)]
        for idx, child in enumerate(dict_children):
            _render_tree_node(
                child,
                prefix=child_prefix,
                is_last=idx == len(dict_children) - 1,
                recommended_ids=recommended_ids,
                lines=lines,
            )


def render_pruning_tree(dossier: dict[str, Any]) -> str:
    """Render an empirical futures dossier as a clean Unicode Branch Pruning Tree."""
    if not isinstance(dossier, dict):
        return ""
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

    cache_hdr = " ⚡ cached" if (dossier.get("cache_hit") or any(bool(n.get("cache_hit")) for n in nodes)) else ""
    lines = [
        f"Future Pruning Tree — {goal}{cache_hdr}",
        "  " + " | ".join(meta_parts),
    ]
    for idx, node in enumerate(nodes):
        _render_tree_node(
            node,
            prefix="  ",
            is_last=idx == len(nodes) - 1,
            recommended_ids=recommended_ids,
            lines=lines,
        )
    if rec_path:
        lines.append(f"  Winner path: {' → '.join(rec_path)}")
    elif rec_id:
        lines.append(f"  Winner: {rec_id}")
    return "\n".join(lines)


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
        if not rel_str or rel_str.startswith(("/", "\\")):
            errors.append(f"Rejected unsafe absolute file_edit path: {rel_str!r}")
            continue
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            errors.append(f"Rejected path traversal in file_edits: {rel_str!r}")
            continue
        dest = (root_resolved / rel).resolve()
        try:
            dest.relative_to(root_resolved)
        except ValueError:
            errors.append(f"Rejected escaped path in file_edits: {rel_str!r}")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content), encoding="utf-8")
    return (len(errors) == 0, errors)


def list_receipts(limit: int = 20) -> dict[str, Any]:
    """List recent signed empirical verification receipts from ``awmodel`` or the local JSONL ledger."""
    bounded = max(1, min(500, int(limit)))
    exe = shutil.which("awmodel")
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
        except (OSError, subprocess.SubprocessError, ValueError):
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
                except ValueError:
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
    return {
        "ok": True,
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
        "markdown": markdown,
        "receipt": receipt,
    }


def attest_latest_receipt(*, ledger_path: str | Path | None = None) -> dict[str, Any]:
    """Read the latest signed receipt from the JSONL ledger and format its attestation proof."""
    if ledger_path is not None:
        lpath = Path(ledger_path).expanduser()
    else:
        env_ledger = (os.environ.get("AITHER_RECEIPT_LEDGER") or "").strip()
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
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    latest = obj
        except OSError as exc:
            return {"ok": False, "ledger_path": str(lpath), "error": str(exc)}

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
) -> dict[str, Any]:
    """Empirically test imagined futures via ``awmodel verify`` or a stdlib MicroSec+sandbox fallback."""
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
                timeout=45,
                check=False,
            )
            if proc.stdout.strip():
                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, dict) and parsed.get("futures"):
                    return parsed
        except (OSError, subprocess.SubprocessError, ValueError):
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

        def _run_py_probe(exec_cwd: str) -> None:
            nonlocal ran_probe, logit
            if not py_probe.strip():
                return
            ran_probe = True
            wrapped = "import os as _os, sys as _sys\n_sys.path.insert(0, _os.getcwd())\n" + py_probe
            proc = subprocess.run(
                [sys.executable, "-I", "-c", wrapped],
                cwd=exec_cwd,
                env=scrubbed_env,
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
    rec = next((r["id"] for r in tested if r["microsec_verdict"] != "BLOCK"), "")
    winning_edits: dict[str, Any] | None = None
    for raw in candidates:
        if str(raw.get("id") or "") == rec and isinstance(raw.get("file_edits"), dict):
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
    return dossier
