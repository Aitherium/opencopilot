"""Command-line interface for OpenCopilot."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .bricks import (
    attest_latest_receipt,
    install_command,
    list_receipts,
    microsec_triage,
    probe_bricks,
    render_pruning_tree,
    run_brick,
    verify_futures,
)
from .client import (
    OPENCOPILOT_MANIFEST_URL,
    PRESETS,
    RouterTarget,
    probe_endpoint,
    render_client_config,
    resolve_router_url,
    set_router_policy,
)
from .guard import exceeds_threshold, render_markdown, render_sarif, scan_repository
from .shield import guard_tool_call, redact_secrets, scan_prompt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opencopilot",
        description="Open-source CLI & policy client for OpenCopilot (opencopilot.dev), Aither Router, and openAW.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate configuration for a coding harness or IDE")
    p_init.add_argument(
        "--client",
        default="awdk",
        choices=["awdk", "awsh", "claude_code", "codex", "cursor", "openaw_mcp", "discord"],
    )
    p_init.add_argument("--preset", default="balanced", choices=list(PRESETS.keys()))
    p_init.add_argument("--router", default="local", help="'local', 'aitherium', or a custom https://.../v1 URL")
    p_init.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_preset = sub.add_parser("preset", help="Update the active /v1/fusion/policy preset on your router")
    p_preset.add_argument("preset", choices=list(PRESETS.keys()))
    p_preset.add_argument("--max-task-cost", type=float, default=None, help="Per-task USD spend cap")
    p_preset.add_argument("--tenant", default=None, help="Optional workspace / tenant ID")
    p_preset.add_argument("--router", default="local", help="Router target URL or 'local' / 'aitherium'")

    p_doc = sub.add_parser("doctor", help="Check local Aither Router and opencopilot.dev / openAW reachability")
    p_doc.add_argument("--router", default="local", help="Router target URL or 'local' / 'aitherium'")

    p_pack = sub.add_parser("dev-pack", help="Print the 1-command OpenCopilot Dev Env Pack (AitherZeal-35B + awdk + awsh TUI + awpack + AitherZero + awsettings)")
    p_pack.add_argument("--preset", default="balanced", choices=list(PRESETS.keys()))
    p_pack.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON manifest")

    p_guard = sub.add_parser("guard", help="Local-first autonomous PR, CI/CD, AST, secret, and supply-chain security scanner")
    p_guard.add_argument("path", nargs="?", default=".", help="Repository or directory to scan")
    p_guard.add_argument("--diff", default=None, dest="diff_range", help="Optional git diff range (e.g. origin/main...HEAD)")
    p_guard.add_argument("--format", default="text", choices=["text", "json", "markdown", "sarif"], dest="fmt")
    p_guard.add_argument("--sarif", default=None, dest="sarif_path", help="Also write SARIF 2.1.0 output to this file")
    p_guard.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "none"])
    p_guard.add_argument("--llm-url", default=None, help="Optional OpenAI-compatible router URL for local semantic triage")
    p_guard.add_argument("--llm-model", default="aitherzeal-35b", help="Model name for optional local semantic triage")

    p_shield = sub.add_parser("shield", help="Local real-time prompt-injection firewall, PII/secret redactor, and tool-call guard")
    p_shield.add_argument("--text", default=None, help="Input text to scan/redact (defaults to stdin)")
    p_shield.add_argument("--redact", action="store_true", help="Redact secrets and PII instead of only scanning")
    p_shield.add_argument("--tool", default=None, help="Optional tool name to run pre-execution tool-call guard")
    p_shield.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_bricks = sub.add_parser(
        "bricks",
        help="Inspect or invoke the 7 cognitive bricks (awpredict, awm, awgraph, awrepl, awrecurse, awgit, awrise/awroutine), MicroSec, awneuron, awmodel, awharness & awengine",
    )
    p_bricks.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=["status", "install-cmd", "triage", "run", "verify", "receipts", "attest"],
    )
    p_bricks.add_argument("--brick", default="", help="Target brick name for 'run' (supports awroutine alias)")
    p_bricks.add_argument("--subaction", default="status", help="Subcommand to pass to the brick")
    p_bricks.add_argument("--target", default="", help="Query, path, or payload for run/triage")
    p_bricks.add_argument("--goal", default="", help="Goal description for 'verify'")
    p_bricks.add_argument("--candidates-json", default="", help="JSON array of candidate futures for 'verify'")
    p_bricks.add_argument("--cwd", default=".", help="Working directory for empirical probes")
    p_bricks.add_argument("--no-shell", action="store_true", help="Disable shell probes during 'verify'")
    p_bricks.add_argument("--no-neurons", action="store_true", help="Skip neuron swarm during 'verify'")
    p_bricks.add_argument("--fuzz", action="store_true", help="Enable adversarial fuzzing during 'verify'")
    p_bricks.add_argument("--no-cache", action="store_true", help="Bypass signed receipt cache during 'verify'")
    p_bricks.add_argument("--tree", action="store_true", help="Render the Branch Pruning Tree for 'verify'")
    p_bricks.add_argument("--limit", type=int, default=20, help="Maximum receipts to return for 'receipts'")
    p_bricks.add_argument("--no-planes", action="store_true", help="Skip live local world-model plane HTTP probe")
    p_bricks.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "init":
        cfg = render_client_config(client=args.client, preset=args.preset, router=args.router)
        if args.as_json:
            print(json.dumps(cfg, indent=2))
        else:
            print(f"# {cfg['filename']}\n{cfg['snippet']}")
        return 0

    if args.command == "preset":
        target = RouterTarget(
            base_url=resolve_router_url(args.router),
            api_key=os.environ.get("AITHER_ROUTER_KEY"),
        )
        status, body = set_router_policy(
            target,
            preset=args.preset,
            max_task_cost_usd=args.max_task_cost,
            tenant_id=args.tenant,
        )
        print(json.dumps({"status": status, "response": body}, indent=2))
        return 0 if 200 <= status < 300 else 1

    if args.command == "doctor":
        router_url = resolve_router_url(args.router)
        checks = {
            "router_models": probe_endpoint(f"{router_url}/models"),
            "opencopilot_manifest": probe_endpoint(OPENCOPILOT_MANIFEST_URL),
            "byok_openrouter_env_set": bool(os.environ.get("OPENROUTER_API_KEY")),
            "cognitive_bricks": probe_bricks(probe_planes=True),
        }
        print(json.dumps(checks, indent=2))
        return 0 if checks["opencopilot_manifest"]["ok"] else 1

    if args.command == "dev-pack":
        plan = {
            "pack": "opencopilot.dev",
            "preset": args.preset,
            "default_model": "aitherzeal-35b",
            "awpack": "opencopilot.dev",
            "awsettings_domain": "opencopilot",
            "awskill": "opencopilot-dev-pack",
            "aitherzero_playbook": "Invoke-AitherPlaybook -Name opencopilot-dev",
            "cognitive_bricks": [
                "awpredict",
                "awm",
                "awgraph",
                "awrepl",
                "awrecurse",
                "awgit",
                "awrise",
                "microsec",
                "awneuron",
                "awmodel",
                "awharness",
                "awengine",
            ],
            "quickstart": [
                "pip install awdk openaw-copilot",
                install_command(),
                "adk login && adk pack enable opencopilot.dev",
                f"opencopilot preset {args.preset}",
                "adk harness up && awsh",
            ],
            "links": {
                "hub": "https://opencopilot.dev",
                "openaw": "https://www.openaw.org/p/opencopilot",
                "router": "https://aitherium.com/router/",
                "github": "https://github.com/Aitherium/opencopilot",
            },
        }
        if args.as_json:
            print(json.dumps(plan, indent=2))
        else:
            print("# OpenCopilot Dev Env Pack (AitherZeal-35B + awdk + awsh TUI)")
            for step in plan["quickstart"]:
                print(step)
            print(f"# AitherZero Playbook: {plan['aitherzero_playbook']}")
        return 0

    if args.command == "guard":
        report = scan_repository(
            args.path,
            diff_range=args.diff_range,
            llm_url=args.llm_url,
            llm_model=args.llm_model,
            llm_api_key=os.environ.get("AITHER_ROUTER_KEY") or os.environ.get("OPENAI_API_KEY"),
        )
        if args.sarif_path:
            with open(args.sarif_path, "w", encoding="utf-8") as fh:
                json.dump(render_sarif(report), fh, indent=2)
        if args.fmt == "json":
            print(json.dumps(report, indent=2))
        elif args.fmt == "sarif":
            print(json.dumps(render_sarif(report), indent=2))
        elif args.fmt == "markdown":
            print(render_markdown(report))
        else:
            c = report["counts"]
            print(
                f"OpenCopilot Guard: scanned {report['scanned_files']} files — "
                f"{report['finding_count']} findings "
                f"(critical={c['critical']}, high={c['high']}, medium={c['medium']}, low={c['low']})"
            )
            for f in report["findings"]:
                print(f"  [{f['severity'].upper()}] {f['rule_id']} {f['file']}:{f['line']} — {f['title']}")
        return 1 if exceeds_threshold(report, args.fail_on) else 0

    if args.command == "shield":
        raw = args.text if args.text is not None else sys.stdin.read()
        if args.tool:
            verdict = guard_tool_call(args.tool, raw)
            out = verdict.to_dict()
            print(json.dumps(out, indent=2) if args.as_json else f"{verdict.verdict.upper()} (risk={verdict.risk_score})")
            return 0 if verdict.safe else 1
        if args.redact:
            res = redact_secrets(raw)
            print(json.dumps(res, indent=2) if args.as_json else res["redacted_text"])
            return 0
        verdict = scan_prompt(raw)
        print(json.dumps(verdict.to_dict(), indent=2) if args.as_json else f"{verdict.verdict.upper()} (risk={verdict.risk_score})")
        return 0 if verdict.safe else 1

    if args.command == "bricks":
        if args.action == "install-cmd":
            cmd = install_command()
            print(json.dumps({"install_cmd": cmd}, indent=2) if args.as_json else cmd)
            return 0
        if args.action == "triage":
            res = microsec_triage(args.target)
            print(json.dumps(res, indent=2) if args.as_json else f"{res['verdict'].upper()} (findings={len(res['findings'])})")
            return 0 if res["ok"] else 1
        if args.action == "receipts":
            res = list_receipts(limit=args.limit)
            if args.as_json:
                print(json.dumps(res, indent=2))
            else:
                receipts = res.get("receipts") or []
                print(f"Empirical verification receipts ({len(receipts)}):")
                for item in receipts:
                    rid = item.get("future_id") or item.get("id") or item.get("key", "")[:12]
                    verdict = item.get("verdict") or (item.get("result") or {}).get("verdict") or "UNKNOWN"
                    goal = item.get("goal") or (item.get("result") or {}).get("title") or ""
                    print(f"  - {rid} [{verdict}] {goal}")
            return 0 if res.get("ok") else 1
        if args.action == "attest":
            res = attest_latest_receipt()
            if args.as_json:
                print(json.dumps(res, indent=2))
            elif res.get("ok"):
                print(res["markdown"])
            else:
                print(res.get("error") or "No signed verification receipts found")
            return 0 if res.get("ok") else 1
        if args.action == "verify":
            if not args.candidates_json:
                print(json.dumps({"ok": False, "error": "Provide --candidates-json for opencopilot bricks verify"}))
                return 2
            try:
                cands = json.loads(args.candidates_json)
            except ValueError as exc:
                print(json.dumps({"ok": False, "error": f"Invalid --candidates-json: {exc}"}))
                return 2
            res = verify_futures(
                args.goal or args.target or "verify candidate futures",
                cands,
                cwd=args.cwd,
                allow_shell_probes=not args.no_shell,
                enable_neurons=not args.no_neurons,
                enable_fuzz=args.fuzz,
                use_cache=not args.no_cache,
            )
            if args.as_json:
                if args.tree:
                    res["pruning_tree"] = render_pruning_tree(res)
                print(json.dumps(res, indent=2))
            elif args.tree:
                print(render_pruning_tree(res))
            else:
                print(res.get("llm_brief") or json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        if args.action == "run":
            if not args.brick:
                print(json.dumps({"ok": False, "error": "Provide --brick <name> for opencopilot bricks run"}))
                return 2
            res = run_brick(args.brick, args.subaction, args.target)
            print(json.dumps(res, indent=2))
            return 0 if res.get("ok") else 1
        report = probe_bricks(probe_planes=not args.no_planes)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"OpenCopilot cognitive stack: {report['ready_count']}/{report['total_count']} ready")
            for bid, info in report["bricks"].items():
                mark = "OK  " if info["ready"] else "MISS"
                ver = f" v{info['version']}" if info.get("version") else ""
                print(f"  [{mark}] {bid:10s}{ver}  — {info['role']}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
