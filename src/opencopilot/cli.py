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

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
