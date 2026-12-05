"""Command-line interface for OpenCopilot."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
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
        choices=["awdk", "claude_code", "codex", "cursor", "openaw_mcp", "discord"],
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
            "quickstart": [
                "pip install aither-adk opencopilot-cli",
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

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
