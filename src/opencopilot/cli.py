"""Command-line interface for OpenCopilot."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .bricks import (
    COGNITIVE_BRICKS,
    attest_latest_receipt,
    install_command,
    install_plan,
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
    _profile_token,
    load_aither_auth_profile,
    load_aither_config,
    load_aither_provider_keys,
    load_session_bearer,
    load_tui_env,
    probe_endpoint,
    probe_local_endpoints,
    render_client_config,
    resolve_auth_token,
    resolve_cloud_router_url,
    resolve_default_model,
    resolve_router_url,
    resolve_tenant_and_workspace,
    set_router_policy,
)
from .guard import build_guard_parser, run_guard
from .shield import build_shield_parser, run_shield


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opencopilot",
        description="Local-first CLI & policy client for OpenCopilot (opencopilot.dev), Aither Router, and openAW (MITNC-1.0).",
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
    p_init.add_argument("--fast-model", default=None, help="Optional Tier-0 fast model override")
    p_init.add_argument("--architect-model", default=None, help="Optional Tier-0 architect model override")
    p_init.add_argument("--builder-model", default=None, help="Optional Tier-1 builder model override")
    p_init.add_argument("--closer-model", default=None, help="Optional Tier-2 closer model override")
    p_init.add_argument(
        "--allow-cloud-egress",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Explicitly allow or forbid cloud egress",
    )
    p_init.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    p_preset = sub.add_parser("preset", help="Update the active /v1/fusion/policy preset on your router")
    p_preset.add_argument("preset", choices=list(PRESETS.keys()))
    p_preset.add_argument("--max-task-cost", type=float, default=None, help="Per-task USD spend cap")
    p_preset.add_argument("--tenant", default=None, help="Optional workspace / tenant ID")
    p_preset.add_argument("--router", default="local", help="Router target URL or 'local' / 'aitherium'")
    p_preset.add_argument("--fast-model", default=None, help="Optional Tier-0 fast model override")
    p_preset.add_argument("--architect-model", default=None, help="Optional Tier-0 architect model override")
    p_preset.add_argument("--builder-model", default=None, help="Optional Tier-1 builder model override")
    p_preset.add_argument("--closer-model", default=None, help="Optional Tier-2 closer model override")
    p_preset.add_argument(
        "--allow-cloud-egress",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Explicitly allow or forbid cloud egress",
    )

    p_doc = sub.add_parser("doctor", help="Check local Aither Router and opencopilot.dev / openAW reachability")
    p_doc.add_argument("--router", default="local", help="Router target URL or 'local' / 'aitherium'")

    p_pack = sub.add_parser("dev-pack", help="Print the 1-command OpenCopilot Dev Env Pack (AitherZeal-35B + awdk + awsh TUI + awpack + AitherZero + awsettings)")
    p_pack.add_argument("--preset", default="balanced", choices=list(PRESETS.keys()))
    p_pack.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON manifest")

    p_guard = sub.add_parser("guard", help="Local-first autonomous PR, CI/CD, AST, secret, and supply-chain security scanner")
    build_guard_parser(p_guard)

    p_shield = sub.add_parser("shield", help="Local real-time prompt-injection firewall, PII/secret redactor, and tool-call guard")
    build_shield_parser(p_shield)

    p_bricks = sub.add_parser(
        "bricks",
        help=(
            "Inspect or invoke the 15 cognitive & stack bricks (awpredict, awm, awgraph, awrepl, "
            "awrecurse, awgit, awrise/awroutine, MicroSec, awneuron, awmodel, awharness, awengine, "
            "awseal, awsettings, awrouter)"
        ),
    )
    p_bricks.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=["status", "install-cmd", "install-plan", "triage", "run", "verify", "receipts", "attest"],
    )
    p_bricks.add_argument("target_pos", nargs="?", default="", help="Optional positional payload/target for 'triage'")
    p_bricks.add_argument("--brick", default="", help="Target brick name for 'run' (supports awroutine alias)")
    p_bricks.add_argument("--subaction", default="status", help="Subcommand to pass to the brick")
    p_bricks.add_argument("--target", default="", help="Query, path, or payload for run/triage")
    p_bricks.add_argument("--payload", default="", help="Explicit payload string for 'triage'")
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
        cfg = render_client_config(
            client=args.client,
            preset=args.preset,
            router=args.router,
            fast_model=args.fast_model,
            architect_model=args.architect_model,
            builder_model=args.builder_model,
            closer_model=args.closer_model,
            allow_cloud_egress=args.allow_cloud_egress,
        )
        if args.as_json:
            print(json.dumps(cfg, indent=2))
        else:
            print(f"# {cfg['filename']}\n{cfg['snippet']}")
        return 0

    if args.command == "preset":
        base_url = resolve_router_url(args.router)
        api_key = resolve_auth_token(base_url=base_url)
        tid, wid = resolve_tenant_and_workspace(args.tenant)
        target = RouterTarget(
            base_url=base_url,
            api_key=api_key,
        )
        try:
            status, body = set_router_policy(
                target,
                preset=args.preset,
                max_task_cost_usd=args.max_task_cost,
                tenant_id=tid,
                workspace_id=wid,
                fast_model=args.fast_model,
                architect_model=args.architect_model,
                builder_model=args.builder_model,
                closer_model=args.closer_model,
                allow_cloud_egress=args.allow_cloud_egress,
            )
        except (OSError, ValueError) as exc:
            status, body = 0, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        print(json.dumps({"status": status, "response": body}, indent=2))
        return 0 if 200 <= status < 300 else 1

    if args.command == "doctor":
        router_url = resolve_router_url(args.router)
        cloud_url = resolve_cloud_router_url()
        api_key = resolve_auth_token(base_url=router_url)
        router_models = probe_endpoint(f"{router_url}/models", api_key=api_key)
        aitherium_models = (
            router_models
            if router_url.rstrip("/") == cloud_url.rstrip("/")
            else probe_endpoint(f"{cloud_url}/models", api_key=resolve_auth_token(base_url=cloud_url))
        )
        local_endpoints = probe_local_endpoints()
        auth_prof = load_aither_auth_profile()
        cfg = load_aither_config()
        pkeys = load_aither_provider_keys()
        tui_env = load_tui_env()
        bearer = load_session_bearer()
        auth_token_present = bool(_profile_token(auth_prof))
        checks = {
            "router_models": router_models,
            "aitherium_models": aitherium_models,
            "local_endpoints": local_endpoints,
            "aither_auth": {
                "present": bool(auth_prof),
                "active_profile": auth_prof.get("active_profile"),
                "tenant_id": auth_prof.get("tenant_id"),
                "workspace_id": auth_prof.get("workspace_id"),
                "has_token": auth_token_present or bool(bearer),
                "mcp_url": auth_prof.get("mcp_url"),
            },
            "aither_config": {
                "present": bool(cfg),
                "inference_url": cfg.get("inference_url"),
                "inference_model": cfg.get("inference_model"),
                "default_backend": cfg.get("default_backend"),
                "tenant_id": cfg.get("tenant_id"),
                "workspace_id": cfg.get("workspace_id"),
                "has_api_key": bool(cfg.get("api_key") or cfg.get("token")),
            },
            "auth_keys_configured": {
                "AITHER_ROUTER_KEY": bool(os.environ.get("AITHER_ROUTER_KEY")),
                "AITHER_API_KEY": bool(os.environ.get("AITHER_API_KEY")),
                "AITHERIUM_API_KEY": bool(os.environ.get("AITHERIUM_API_KEY")),
                "auth_json": auth_token_present,
                "session_bearer": bool(bearer),
                "config_json": bool(cfg.get("api_key") or cfg.get("token")),
                "provider_keys_json": bool(pkeys),
                "tui_env": bool(tui_env),
                "OPENROUTER_API_KEY": bool(os.environ.get("OPENROUTER_API_KEY") or pkeys.get("openrouter") or tui_env.get("OPENROUTER_API_KEY")),
                "DEEPSEEK_API_KEY": bool(os.environ.get("DEEPSEEK_API_KEY") or pkeys.get("deepseek") or tui_env.get("DEEPSEEK_API_KEY")),
                "GEMINI_API_KEY": bool(os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or pkeys.get("gemini") or pkeys.get("google") or tui_env.get("GEMINI_API_KEY") or tui_env.get("GOOGLE_API_KEY")),
                "ANTHROPIC_API_KEY": bool(os.environ.get("ANTHROPIC_API_KEY") or pkeys.get("anthropic") or tui_env.get("ANTHROPIC_API_KEY")),
                "OPENAI_API_KEY": bool(os.environ.get("OPENAI_API_KEY") or pkeys.get("openai") or tui_env.get("OPENAI_API_KEY")),
            },
            "resolved_router_url": router_url,
            "resolved_model": resolve_default_model(base_url=router_url, api_key=api_key, timeout=1.0),
            "opencopilot_manifest": probe_endpoint(OPENCOPILOT_MANIFEST_URL),
            "byok_openrouter_env_set": bool(os.environ.get("OPENROUTER_API_KEY")),
            "cognitive_bricks": probe_bricks(probe_planes=True),
        }
        print(json.dumps(checks, indent=2))
        if args.router == "aitherium":
            return 0 if checks["aitherium_models"]["ok"] else 1
        if args.router != "local":
            return 0 if checks["router_models"]["ok"] else 1
        healthy = bool(
            checks["router_models"]["ok"]
            or checks["aitherium_models"]["ok"]
            or any(ep.get("ok") for ep in checks["local_endpoints"])
            or checks["opencopilot_manifest"]["ok"]
        )
        return 0 if healthy else 1

    if args.command == "dev-pack":
        plan = {
            "pack": "opencopilot-dev",
            "preset": args.preset,
            "default_model": resolve_default_model(timeout=0.6),
            "awpack": "opencopilot-dev",
            "awsettings_domain": "opencopilot",
            "awskill": "opencopilot-dev-pack",
            "aitherzero_playbook": "Invoke-AitherPlaybook -Name opencopilot-dev",
            "cognitive_bricks": [row[0] for row in COGNITIVE_BRICKS],
            "quickstart": [
                "pip install awdk openaw-copilot",
                "uv tool install awsh-tui  # or: npm i -g @aitherium/awsh (do NOT run pip install awsh)",
                install_command(),
                "adk login && adk pack install opencopilot-dev && adk pack enable opencopilot-dev",
                f"opencopilot preset {args.preset}",
                "adk harness ensure && awsh",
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
        llm_url = args.llm_url
        if llm_url and not str(llm_url).startswith(("http://", "https://")):
            llm_url = resolve_router_url(str(llm_url))
        try:
            exit_code, _report, rendered = run_guard(
                args.path,
                diff_range=args.diff_range,
                fmt=args.fmt,
                sarif_path=args.sarif_path,
                fail_on=args.fail_on,
                llm_url=llm_url,
                llm_model=args.llm_model,
            )
        except (FileNotFoundError, ValueError, RuntimeError) as exc:
            msg = str(exc)
            if "bad revision" in msg.lower() or "unknown revision" in msg.lower():
                msg = (
                    f"{msg}. Hint: ensure the base ref is fetched locally "
                    "(e.g. `git fetch origin` or `fetch-depth: 0` in actions/checkout)."
                )
            if args.fmt == "json":
                print(json.dumps({"ok": False, "error": msg}, indent=2))
            else:
                print(f"Error: {msg}", file=sys.stderr)
            return 2
        print(rendered)
        return exit_code

    if args.command == "shield":
        exit_code, _payload, rendered = run_shield(
            args.text,
            redact=args.redact,
            tool=args.tool,
            as_json=args.as_json,
        )
        print(rendered)
        return exit_code

    if args.command == "bricks":
        if args.action == "install-cmd":
            cmd = install_command()
            print(json.dumps({"install_cmd": cmd}, indent=2) if args.as_json else cmd)
            return 0
        if args.action == "install-plan":
            plan = install_plan()
            print(json.dumps(plan, indent=2) if args.as_json else plan["install_cmd"])
            return 0
        if args.action == "triage":
            target = str(args.payload or args.target or args.target_pos or "")
            if not target and not sys.stdin.isatty():
                target = sys.stdin.read()
            res = microsec_triage(target, upper_verdict=True)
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
            _jdepth = 0
            _in_str = False
            _esc = False
            for _ch in args.candidates_json:
                if _in_str:
                    if _esc:
                        _esc = False
                    elif _ch == "\\":
                        _esc = True
                    elif _ch == '"':
                        _in_str = False
                elif _ch == '"':
                    _in_str = True
                elif _ch in "[{":
                    _jdepth += 1
                    if _jdepth > 64:
                        print(json.dumps({"ok": False, "error": "Invalid --candidates-json: nesting depth exceeds limit (64)"}))
                        return 2
                elif _ch in "]}" and _jdepth > 0:
                    _jdepth -= 1
            try:
                cands = json.loads(args.candidates_json)
            except (ValueError, RecursionError) as exc:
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
                    res["pruning_tree"] = render_pruning_tree(res, ansi=False)
                print(json.dumps(res, indent=2))
            elif args.tree:
                use_ansi = sys.stdout.isatty() and not bool(os.environ.get("NO_COLOR"))
                print(render_pruning_tree(res, ansi=use_ansi))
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
