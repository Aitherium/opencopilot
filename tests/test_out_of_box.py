"""Tests for out-of-box OpenCopilot discovery, auth, gateway defaults, doctor, preset, and guard."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from opencopilot import cli, client, guard


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, int]:
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def test_cloud_router_default_and_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_CLOUD_ROUTER_URL", raising=False)

    assert client.DEFAULT_CLOUD_ROUTER == "https://mcp.aitherium.com/v1"
    assert client.resolve_cloud_router_url() == "https://mcp.aitherium.com/v1"

    # auth.json gateway_inference_url takes precedence over default
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "idp.aitherium.com::tnt_demo",
                "profiles": {
                    "idp.aitherium.com::tnt_demo": {
                        "access_token": "tok_demo_123",
                        "gateway_inference_url": "https://edge.aitherium.com/v1",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert client.resolve_cloud_router_url() == "https://edge.aitherium.com/v1"

    # Explicit AITHER_CLOUD_ROUTER_URL overrides everything (including legacy api.aitherium.com fallback)
    monkeypatch.setenv("AITHER_CLOUD_ROUTER_URL", "https://api.aitherium.com/v1")
    assert client.resolve_cloud_router_url() == "https://api.aitherium.com/v1"


def test_resolve_auth_token_priority_and_expiry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    for var in (
        "AITHER_ROUTER_KEY",
        "AITHER_API_KEY",
        "AITHERIUM_API_KEY",
        "AITHER_GATEWAY_KEY",
        "OPENCOPILOT_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    # 1. config.json fallback
    (tmp_path / "config.json").write_text(json.dumps({"api_key": "cfg_tok"}), encoding="utf-8")
    assert client.resolve_auth_token() == "cfg_tok"

    # 2. session-bearer beats config.json
    (tmp_path / "session-bearer").write_text("bearer_tok\n", encoding="utf-8")
    assert client.resolve_auth_token() == "bearer_tok"

    # 3. auth.json non-expired profile beats session-bearer; expired profile is skipped
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "expired.idp",
                "profiles": {
                    "expired.idp": {
                        "access_token": "expired_tok",
                        "expires_at": "2020-01-01T00:00:00Z",
                    },
                    "idp.aitherium.com::tnt_live": {
                        "access_token": "live_auth_tok",
                        "expires_at": "2099-01-01T00:00:00Z",
                        "tenant_id": "tnt_live",
                        "workspace_id": "ws_live",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    assert client.resolve_auth_token() == "live_auth_tok"
    assert client.resolve_tenant_and_workspace() == ("tnt_live", "ws_live")

    # 4. AITHER_API_KEY / AITHER_ROUTER_KEY override auth.json
    monkeypatch.setenv("AITHER_API_KEY", "env_aither_api_key")
    assert client.resolve_auth_token() == "env_aither_api_key"
    monkeypatch.setenv("AITHER_ROUTER_KEY", "env_router_key")
    assert client.resolve_auth_token() == "env_router_key"

    # 5. Provider-specific base_url selects matching provider key first
    monkeypatch.setenv("OPENROUTER_API_KEY", "or_key_1")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds_key_1")
    monkeypatch.setenv("OPENAI_API_KEY", "oai_key_1")
    assert client.resolve_auth_token(base_url="https://openrouter.ai/api/v1") == "or_key_1"
    assert client.resolve_auth_token(base_url="https://api.deepseek.com/v1") == "ds_key_1"
    assert client.resolve_auth_token(base_url="https://api.openai.com/v1") == "oai_key_1"

    # 6. Fallback to OPENROUTER/DEEPSEEK/OPENAI when no Aither tokens exist
    for var in ("AITHER_ROUTER_KEY", "AITHER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / "auth.json").unlink()
    (tmp_path / "session-bearer").unlink()
    (tmp_path / "config.json").unlink()
    assert client.resolve_auth_token() == "or_key_1"
    monkeypatch.delenv("OPENROUTER_API_KEY")
    assert client.resolve_auth_token() == "ds_key_1"
    monkeypatch.delenv("DEEPSEEK_API_KEY")
    assert client.resolve_auth_token() == "oai_key_1"


def test_resolve_local_router_cpu_ports_and_cloud_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_ROUTER_URL", raising=False)
    monkeypatch.delenv("OPENCOPILOT_ROUTER_URL", raising=False)
    monkeypatch.delenv("AITHER_CLOUD_ROUTER_URL", raising=False)
    monkeypatch.delenv("AITHER_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("AITHER_MODEL", raising=False)

    class _CpuHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                raw = json.dumps(
                    {
                        "object": "list",
                        "data": [
                            {"id": "locked-model", "accessible": False},
                            {"id": "qwen2.5-1.5b-cpu", "accessible": True},
                        ],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv, port = _start_server(_CpuHandler)
    try:
        monkeypatch.setattr(
            client,
            "probe_router_8150",
            lambda timeout=0.8: {"ok": False, "status": 0, "base_url": "http://127.0.0.1:8150/v1"},
        )
        monkeypatch.setattr(client, "LOCAL_CPU_PORTS", (port,))

        resolved = client.resolve_local_router_url(timeout=0.5)
        assert resolved == f"http://127.0.0.1:{port}/v1"
        assert client.resolve_default_model(base_url=resolved, preset="sovereign") == "qwen2.5-1.5b-cpu"

        # config.json inference_model takes priority over /v1/models
        (tmp_path / "config.json").write_text(
            json.dumps({"inference_model": "aitherbits-4b-cpu", "inference_url": f"http://127.0.0.1:{port}/v1"}),
            encoding="utf-8",
        )
        assert client.resolve_default_model(base_url=resolved, preset="sovereign") == "aitherbits-4b-cpu"
    finally:
        srv.shutdown()
        srv.server_close()

    # With no local servers and no config, fallback to https://mcp.aitherium.com/v1
    (tmp_path / "config.json").unlink()
    monkeypatch.setattr(client, "LOCAL_CPU_PORTS", ())
    assert client.resolve_local_router_url(timeout=0.2) == "https://mcp.aitherium.com/v1"


def test_preset_sends_both_cost_keys_and_auth_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_ROUTER_KEY", raising=False)
    monkeypatch.delenv("AITHER_API_KEY", raising=False)
    captured: dict[str, Any] = {}

    class _PolicyHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            captured["path"] = self.path
            captured["auth"] = self.headers.get("Authorization")
            captured["tenant"] = self.headers.get("X-Aither-Tenant")
            captured["workspace"] = self.headers.get("X-Aither-Workspace")
            captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            raw = json.dumps({"ok": True, "policy": captured["body"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "idp.aitherium.com::tnt_alice",
                "profiles": {
                    "idp.aitherium.com::tnt_alice": {
                        "access_token": "alice_bearer_xyz",
                        "tenant_id": "tnt_alice",
                        "workspace_id": "ws_alice",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    srv, port = _start_server(_PolicyHandler)
    try:
        rc = cli.main(["preset", "sovereign", "--max-task-cost", "0.25", "--router", f"http://127.0.0.1:{port}"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == 200
        assert captured["path"] == "/v1/fusion/policy"
        assert captured["auth"] == "Bearer alice_bearer_xyz"
        assert captured["tenant"] == "tnt_alice"
        assert captured["workspace"] == "ws_alice"
        assert captured["body"]["max_task_cost_usd"] == 0.25
        assert captured["body"]["max_task_usd"] == 0.25
        assert captured["body"]["workspace_id"] == "ws_alice"
    finally:
        srv.shutdown()
        srv.server_close()


def test_doctor_succeeds_when_aitherium_healthy_and_opencopilot_dev_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    secret_val = "aither_secret_should_not_leak"
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "idp.aitherium.com::tnt_doc",
                "profiles": {
                    "idp.aitherium.com::tnt_doc": {
                        "access_token": secret_val,
                        "tenant_id": "tnt_doc",
                        "workspace_id": "ws_doc",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "config.json").write_text(
        json.dumps({"inference_model": "aitherbits-4b", "default_backend": "aitherium"}),
        encoding="utf-8",
    )

    def _fake_probe(url: str, **kwargs: object) -> dict[str, object]:
        if "opencopilot.dev" in url:
            return {"url": url, "ok": False, "status": 0, "error": "unreachable"}
        if "mcp.aitherium.com" in url:
            return {"url": url, "ok": True, "status": 200, "keys": ["data"]}
        return {"url": url, "ok": False, "status": 0}

    monkeypatch.setattr(cli, "resolve_router_url", lambda _r="local": "https://mcp.aitherium.com/v1")
    monkeypatch.setattr(cli, "probe_endpoint", _fake_probe)
    monkeypatch.setattr(cli, "probe_local_endpoints", lambda: [{"port": 8150, "ok": False, "status": 0}])
    monkeypatch.setattr(cli, "probe_bricks", lambda **_kw: {"ready_count": 6, "total_count": 15})
    monkeypatch.setattr(cli, "resolve_default_model", lambda **_kw: "aitherbits-4b")

    rc = cli.main(["doctor"])
    assert rc == 0
    raw_out = capsys.readouterr().out
    assert secret_val not in raw_out
    data = json.loads(raw_out)
    assert data["aitherium_models"]["ok"] is True
    assert data["aither_auth"]["has_token"] is True
    assert data["aither_config"]["inference_model"] == "aitherbits-4b"
    assert data["resolved_model"] == "aitherbits-4b"


def test_guard_zero_network_when_no_llm_url_and_resolves_auth_when_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("AITHER_MODEL", raising=False)
    for var in (
        "AITHER_ROUTER_KEY",
        "AITHER_API_KEY",
        "AITHERIUM_API_KEY",
        "AITHER_GATEWAY_KEY",
        "OPENCOPILOT_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    vuln = tmp_path / "vuln.py"
    vuln.write_text("import os\nos.system('id')\n", encoding="utf-8")

    # No llm_url -> zero network calls
    with mock.patch("opencopilot.guard.urllib.request.urlopen", side_effect=AssertionError("network called!")):
        code, report, _rendered = guard.run_guard(vuln, fail_on="high")
    assert code == 1
    assert report["llm_triage"] is None

    # With llm_url and no explicit llm_model -> resolves token from auth.json and model from /v1/models
    (tmp_path / "auth.json").write_text(
        json.dumps({"access_token": "guard_tok_999"}), encoding="utf-8"
    )
    seen: dict[str, Any] = {}

    class _LlmHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/v1/models":
                raw = json.dumps({"data": [{"id": "cpu-triage-model", "accessible": True}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            raw = json.dumps({"choices": [{"message": {"content": "Fix os.system call"}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv, port = _start_server(_LlmHandler)
    try:
        code2, report2, _ = guard.run_guard(vuln, llm_url=f"http://127.0.0.1:{port}/v1")
        assert code2 == 1
        assert seen["auth"] == "Bearer guard_tok_999"
        assert seen["body"]["model"] == "cpu-triage-model"
        assert report2["llm_triage"] == "Fix os.system call"
    finally:
        srv.shutdown()
        srv.server_close()


def test_init_and_dev_pack_use_mcp_aitherium_and_resolved_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("AITHER_MODEL", raising=False)
    monkeypatch.delenv("AITHER_CLOUD_ROUTER_URL", raising=False)

    (tmp_path / "config.json").write_text(
        json.dumps({"inference_model": "aitherbits-4b-v3-omni"}),
        encoding="utf-8",
    )

    rc_init = cli.main(["init", "--client", "claude_code", "--preset", "sovereign", "--router", "aitherium", "--json"])
    assert rc_init == 0
    init_data = json.loads(capsys.readouterr().out)
    assert "https://mcp.aitherium.com" in init_data["snippet"]
    assert '"max_task_usd":0.0' in init_data["snippet"]
    assert '"max_task_cost_usd":0.0' in init_data["snippet"]
    assert 'export ANTHROPIC_MODEL="aitherbits-4b-v3-omni"' in init_data["snippet"]

    rc_pack = cli.main(["dev-pack", "--json"])
    assert rc_pack == 0
    pack_data = json.loads(capsys.readouterr().out)
    assert pack_data["default_model"] == "aitherbits-4b-v3-omni"


def test_resolve_auth_token_provider_keys_and_tui_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    for var in (
        "AITHER_ROUTER_KEY",
        "AITHER_API_KEY",
        "AITHERIUM_API_KEY",
        "AITHER_GATEWAY_KEY",
        "OPENCOPILOT_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    # config.json placeholder aither_root_local is ignored
    (tmp_path / "config.json").write_text(json.dumps({"api_key": "aither_root_local"}), encoding="utf-8")
    assert client.resolve_auth_token() is None

    # provider_keys.json resolves host-matched and fallback keys
    (tmp_path / "provider_keys.json").write_text(
        json.dumps({"deepseek": "ds_pkeys_1", "google": "gem_pkeys_1"}),
        encoding="utf-8",
    )
    assert client.resolve_auth_token(base_url="https://api.deepseek.com/v1") == "ds_pkeys_1"
    assert client.resolve_auth_token(base_url="https://generativelanguage.googleapis.com/v1beta/openai") == "gem_pkeys_1"
    assert client.resolve_auth_token() == "ds_pkeys_1"

    # tui/.env resolves when provider_keys.json does not have the key
    (tmp_path / "provider_keys.json").unlink()
    (tmp_path / "tui").mkdir(parents=True, exist_ok=True)
    (tmp_path / "tui" / ".env").write_text(
        "# comment\n"
        "export DEEPSEEK_API_KEY='ds_tuienv_1'\n"
        'GEMINI_API_KEY="gem_tuienv_1"\n'
        "ANTHROPIC_API_KEY=ant_tuienv_1\n"
        "OPENAI_API_KEY=oai_tuienv_1\n"
        "OPENROUTER_API_KEY=or_tuienv_1\n",
        encoding="utf-8",
    )
    assert client.resolve_auth_token(base_url="https://api.deepseek.com/v1") == "ds_tuienv_1"
    assert client.resolve_auth_token(base_url="https://generativelanguage.googleapis.com/v1beta/openai") == "gem_tuienv_1"
    assert client.resolve_auth_token(base_url="https://api.anthropic.com/v1") == "ant_tuienv_1"
    assert client.resolve_auth_token(base_url="https://api.openai.com/v1") == "oai_tuienv_1"
    assert client.resolve_auth_token(base_url="https://openrouter.ai/api/v1") == "or_tuienv_1"
    assert client.resolve_auth_token() == "or_tuienv_1"


def test_new_fusion_presets_and_per_tier_cli_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    for var in ("AITHER_DEFAULT_MODEL", "AITHER_MODEL", "AITHER_ROUTER_URL", "AITHER_CLOUD_ROUTER_URL"):
        monkeypatch.delenv(var, raising=False)

    for expected in ("fast", "local-cpu", "hybrid-deepseek-neon", "cloud-byok"):
        assert expected in client.PRESETS

    assert client.PRESETS["fast"]["fast_model"] == "aitherbits-4b-v2"
    assert client.PRESETS["fast"]["architect_model"] == "aitherbits-4b-v2"
    assert client.PRESETS["fast"]["builder_model"] == "aitherbits-4b-v2"
    assert client.PRESETS["fast"]["closer_model"] == "aitherbits-4b-v2"
    assert client.PRESETS["fast"]["allow_cloud_egress"] is False
    assert client.resolve_default_model(preset="local-cpu") == "aitherbits-4b-v3-omni"
    assert client.resolve_default_model(preset="hybrid-deepseek-neon") == "aither-fusion-balanced"
    assert client.resolve_default_model(preset="cloud-byok") == "deepseek-v4-flash"

    rc_init = cli.main(
        [
            "init",
            "--client",
            "awdk",
            "--preset",
            "hybrid-deepseek-neon",
            "--fast-model",
            "aitherbits-4b-v3-omni",
            "--builder-model",
            "deepseek-v4-flash",
            "--closer-model",
            "gemini-4-neon",
            "--allow-cloud-egress",
            "--json",
        ]
    )
    assert rc_init == 0
    init_data = json.loads(capsys.readouterr().out)
    assert "adk fusion configure --preset hybrid-deepseek-neon" in init_data["snippet"]
    assert "--builder deepseek-v4-flash" in init_data["snippet"]
    assert "--closer gemini-4-neon" in init_data["snippet"]

    captured: dict[str, Any] = {}

    class _PolicyTierHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def do_PUT(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            raw = json.dumps({"ok": True, "policy": captured["body"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv, port = _start_server(_PolicyTierHandler)
    try:
        rc = cli.main(
            [
                "preset",
                "hybrid-deepseek-neon",
                "--fast-model",
                "aitherbits-4b-v3-omni",
                "--architect-model",
                "gemini-4-neon",
                "--builder-model",
                "deepseek-v4-flash",
                "--closer-model",
                "gemini-4-neon",
                "--allow-cloud-egress",
                "--router",
                f"http://127.0.0.1:{port}",
            ]
        )
        assert rc == 0
        _ = capsys.readouterr()
        assert captured["body"]["preset"] == "hybrid-deepseek-neon"
        assert captured["body"]["tier0_fast_model"] == "aitherbits-4b-v3-omni"
        assert captured["body"]["tier0_architect_model"] == "gemini-4-neon"
        assert captured["body"]["tier1_builder_model"] == "deepseek-v4-flash"
        assert captured["body"]["tier2_closer_model"] == "gemini-4-neon"
        assert captured["body"]["allow_cloud_egress"] is True

        rc2 = cli.main(
            [
                "preset",
                "local-cpu",
                "--no-allow-cloud-egress",
                "--router",
                f"http://127.0.0.1:{port}",
            ]
        )
        assert rc2 == 0
        _ = capsys.readouterr()
        assert captured["body"]["preset"] == "local-cpu"
        assert captured["body"]["allow_cloud_egress"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_preset_allow_cloud_egress_and_unreachable_router_no_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    import socket
    import subprocess
    import sys

    assert client.PRESETS["sovereign"]["allow_cloud_egress"] is False
    assert client.PRESETS["balanced"]["allow_cloud_egress"] is True
    assert client.PRESETS["max"]["allow_cloud_egress"] is True

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]

    dead_router = f"http://127.0.0.1:{dead_port}/v1"
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))

    rc = cli.main(["preset", "fast", "--router", dead_router])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err == ""
    out = json.loads(captured.out)
    assert out["status"] == 0
    assert out["response"]["ok"] is False
    assert isinstance(out["response"]["error"], str) and out["response"]["error"]

    env = dict(os.environ)
    env["AITHER_HOME"] = str(tmp_path)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "opencopilot.cli", "preset", "fast", "--router", dead_router],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 1
    assert proc.stderr == ""
    assert "Traceback" not in proc.stdout and "Traceback" not in proc.stderr
    sub_out = json.loads(proc.stdout)
    assert sub_out["status"] == 0
    assert sub_out["response"]["ok"] is False
    assert isinstance(sub_out["response"]["error"], str) and sub_out["response"]["error"]


def test_hybrid_deepseek_and_hybrid_neon_preset_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    for preset, expected_model in (
        ("hybrid-deepseek", "aither-fusion-hybrid-deepseek"),
        ("hybrid-neon", "aither-fusion-hybrid-neon"),
    ):
        assert preset in client.PRESETS
        assert client.resolve_default_model(preset=preset) == expected_model
        rc = cli.main(["init", "--client", "awdk", "--preset", preset, "--json"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert f"--preset {preset}" in out["snippet"]


