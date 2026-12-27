"""Regression tests for M5B onboarding & provisioning fixes (AWCOP-01..09, M5B-REPO-01..04)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from opencopilot import cli, client, guard

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_byok_starter_preset_available_across_cli_and_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """M5B-REPO-02: byok-starter preset must exist and work in init & render_client_config."""
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    assert "byok-starter" in client.PRESETS
    cfg = client.PRESETS["byok-starter"]
    assert cfg["requires_byok"] is True
    assert cfg["allow_cloud_egress"] is True
    assert cfg.get("require_local_gpu") is False

    rc = cli.main(["init", "--client", "awdk", "--preset", "byok-starter", "--router", "local", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["client"] == "awdk"
    assert "--preset byok-starter" in out["snippet"]


def test_awdk_render_client_config_uses_real_adk_commands() -> None:
    """AWCOP-01: Never emit phantom `adk solve` or `adk auth add` for any preset."""
    for preset in client.PRESETS:
        with mock.patch("opencopilot.client.resolve_local_router_url", return_value=client.DEFAULT_LOCAL_ROUTER):
            out = client.render_client_config(client="awdk", preset=preset, router="local")
        snippet = out["snippet"]
        assert "adk solve" not in snippet, f"Phantom 'adk solve' found for preset {preset}"
        assert "adk auth add" not in snippet, f"Phantom 'adk auth add' found for preset {preset}"
        assert f"adk fusion run --preset {preset}" in snippet


def test_dev_pack_uses_canonical_slug_and_valid_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AWCOP-02 / M5B-REPO-03: dev-pack emits opencopilot-dev, install-before-enable, awsh-tui, adk harness ensure."""
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    rc = cli.main(["dev-pack", "--preset", "byok-starter", "--json"])
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["pack"] == "opencopilot-dev"
    assert plan["awpack"] == "opencopilot-dev"
    joined = "\n".join(plan["quickstart"])
    assert "adk pack install opencopilot-dev && adk pack enable opencopilot-dev" in joined
    assert "awsh-tui" in joined
    assert "adk harness ensure && awsh" in joined
    assert "adk harness up" not in joined
    assert "adk pack enable opencopilot.dev" not in joined


def test_license_honesty_across_repo_metadata_and_docs() -> None:
    """AWCOP-03 / M5B-REPO-01: Root LICENSE, pyproject.toml, README.md, and action.yml agree on MITNC-1.0."""
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MITNC-1.0" in license_text

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "LicenseRef-MITNC-1.0" in pyproject_text
    assert "Apache-2.0" not in pyproject_text

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Apache-2.0" not in readme_text
    assert "MITNC-1.0" in readme_text
    assert "## License" in readme_text

    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "Apache-2.0" not in action_text
    assert "MITNC-1.0" in action_text


def test_fusion_policy_schema_matches_all_presets_and_set_router_policy_payload() -> None:
    """AWCOP-04: spec/fusion-policy.schema.json accepts every CLI preset and every set_router_policy() field."""
    schema = json.loads((REPO_ROOT / "spec" / "fusion-policy.schema.json").read_text(encoding="utf-8"))
    props = schema["properties"]

    schema_presets = set(props["preset"]["enum"])
    for preset in client.PRESETS:
        assert preset in schema_presets, f"Preset '{preset}' missing from fusion-policy.schema.json"

    byok_providers = set(props["byok_provider"]["enum"])
    assert {"gemini", "google"}.issubset(byok_providers)

    captured_payload: dict[str, object] = {}

    def fake_http_json(url, method="GET", payload=None, api_key=None, timeout=8.0, extra_headers=None):
        if isinstance(payload, dict):
            captured_payload.update(payload)
        return 200, {"ok": True}

    target = client.RouterTarget(base_url="http://127.0.0.1:8150/v1", api_key="test-key")
    with mock.patch("opencopilot.client._http_json", side_effect=fake_http_json):
        status, _body = client.set_router_policy(
            target,
            preset="hybrid-deepseek-neon",
            max_task_cost_usd=1.0,
            tenant_id="tnt_test",
            workspace_id="ws_test",
            fast_model="aitherbits-4b-v3-omni",
            architect_model="gemini-4-neon",
            builder_model="deepseek-v4-flash",
            closer_model="gemini-4-neon",
            allow_cloud_egress=True,
        )
    assert status == 200
    assert captured_payload, "Expected payload from set_router_policy()"
    unknown_keys = set(captured_payload.keys()) - set(props.keys())
    assert not unknown_keys, f"set_router_policy() emitted keys rejected by schema: {sorted(unknown_keys)}"


def test_guard_diff_bad_ref_and_invalid_range_exit_2_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """AWCOP-05: Bad git revision or invalid diff range emits clean exit 2 error (text & JSON), no traceback."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "hello.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    # 1. Text mode bad revision via cli.main
    rc = cli.main(["guard", str(repo), "--diff", "nonexistent_ref...HEAD"])
    cap = capsys.readouterr()
    assert rc == 2
    assert "Traceback" not in cap.err and "Traceback" not in cap.out
    assert "Error:" in cap.err
    assert "fetch-depth: 0" in cap.err

    # 2. JSON mode bad revision via cli.main
    rc_json = cli.main(["guard", str(repo), "--diff", "nonexistent_ref...HEAD", "--format", "json"])
    cap_json = capsys.readouterr()
    assert rc_json == 2
    assert "Traceback" not in cap_json.err and "Traceback" not in cap_json.out
    parsed = json.loads(cap_json.out)
    assert parsed["ok"] is False
    assert "fetch-depth: 0" in parsed["error"]

    # 3. Invalid diff range via guard.main directly
    rc_bad = guard.main([str(repo), "--diff", "HEAD;id", "--format", "json"])
    cap_bad = capsys.readouterr()
    assert rc_bad == 2
    assert "Traceback" not in cap_bad.err and "Traceback" not in cap_bad.out
    assert json.loads(cap_bad.out)["ok"] is False


def test_load_aither_auth_profile_contract_section_1_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AWCOP-06: Profile resolution strictly follows active_profile -> portal -> cloud -> local -> URL-keyed."""
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))

    # 1. portal beats earlier URL-keyed profile when active_profile is missing/expired
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "expired_one",
                "profiles": {
                    "expired_one": {"access_token": "old", "expires_at": "2020-01-01T00:00:00Z"},
                    "https://earlier.example.test": {"access_token": "url_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "local": {"access_token": "local_real_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "cloud": {"access_token": "cloud_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "portal": {"access_token": "portal_tok", "expires_at": "2099-01-01T00:00:00Z"},
                },
            }
        ),
        encoding="utf-8",
    )
    prof = client.load_aither_auth_profile()
    assert prof["active_profile"] == "portal"
    assert prof["access_token"] == "portal_tok"

    # 2. cloud beats local and URL-keyed when portal is absent
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "profiles": {
                    "https://earlier.example.test": {"access_token": "url_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "local": {"access_token": "local_real_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "cloud": {"access_token": "cloud_tok", "expires_at": "2099-01-01T00:00:00Z"},
                },
            }
        ),
        encoding="utf-8",
    )
    prof = client.load_aither_auth_profile()
    assert prof["active_profile"] == "cloud"
    assert prof["access_token"] == "cloud_tok"

    # 3. active_profile == "local" with real token wins; placeholder falls through to portal
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "local",
                "profiles": {
                    "local": {"access_token": "aither_root_local"},
                    "portal": {"access_token": "portal_tok", "expires_at": "2099-01-01T00:00:00Z"},
                },
            }
        ),
        encoding="utf-8",
    )
    prof = client.load_aither_auth_profile()
    assert prof["active_profile"] == "portal"
    assert prof["access_token"] == "portal_tok"

    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "local",
                "profiles": {
                    "local": {"access_token": "explicit_local_tok", "expires_at": "2099-01-01T00:00:00Z"},
                    "portal": {"access_token": "portal_tok", "expires_at": "2099-01-01T00:00:00Z"},
                },
            }
        ),
        encoding="utf-8",
    )
    prof = client.load_aither_auth_profile()
    assert prof["active_profile"] == "local"
    assert prof["access_token"] == "explicit_local_tok"


def test_readme_documents_collision_warnings_and_fetch_depth() -> None:
    """AWCOP-07 / M5B-REPO-04: README warns against PyPI/npm opencopilot collisions & documents fetch-depth: 0."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip install opencopilot" in readme
    assert "npm i opencopilot" in readme
    assert "openaw-copilot" in readme
    assert "fetch-depth: 0" in readme
    assert "opencopilot doctor" in readme
    assert "opencopilot bricks status" in readme


def test_resolve_default_model_byok_starter_overrides_local_config_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Polish: resolve_default_model(..., preset='byok-starter') returns byok-frontier even if config.json sets a local model."""
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    monkeypatch.delenv("AITHER_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("AITHER_MODEL", raising=False)
    (tmp_path / "config.json").write_text(
        json.dumps({"inference_model": "aitherzeal-35b-local"}),
        encoding="utf-8",
    )
    assert client.resolve_default_model(preset="byok-starter") == "byok-frontier"
    assert client.resolve_default_model("http://127.0.0.1:8150/v1", preset="byok-starter") == "byok-frontier"


def test_doctor_does_not_report_local_placeholder_as_authenticated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Polish: doctor uses _profile_token() so unauthenticated 'aither_root_local' placeholder reports auth_json: False."""
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    for env_key in ("AITHER_ROUTER_KEY", "AITHER_API_KEY", "AITHERIUM_API_KEY"):
        monkeypatch.delenv(env_key, raising=False)
    (tmp_path / "auth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "active_profile": "local",
                "profiles": {
                    "local": {"access_token": "aither_root_local"},
                },
            }
        ),
        encoding="utf-8",
    )
    with (
        mock.patch("opencopilot.cli.probe_endpoint", return_value={"ok": True, "status": 200}),
        mock.patch("opencopilot.cli.probe_local_endpoints", return_value=[]),
        mock.patch("opencopilot.cli.probe_bricks", return_value={}),
        mock.patch("opencopilot.cli.resolve_default_model", return_value="aither-auto"),
    ):
        rc = cli.main(["doctor"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["auth_keys_configured"]["auth_json"] is False
    assert payload["aither_auth"]["has_token"] is False

