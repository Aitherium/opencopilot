"""Unit tests for OpenCopilot CLI & config generator."""

from __future__ import annotations

import io
import json
import ssl
import unittest
from unittest import mock

from opencopilot import __version__
from opencopilot.cli import main
from opencopilot.client import (
    DEFAULT_LOCAL_ROUTER,
    PRESETS,
    _is_internal_tls_host,
    _ssl_context_for_url,
    probe_endpoint,
    probe_router_8150,
    render_client_config,
    resolve_local_router_url,
    resolve_router_url,
)


class _FakeResponse:
    def __init__(self, status: int, body: dict) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeResponse:  # noqa: PYI034
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestOpenCopilotClient(unittest.TestCase):
    def test_all_clients_render_cleanly(self) -> None:
        for client in ("awdk", "claude_code", "codex", "cursor", "openaw_mcp", "discord"):
            for preset in PRESETS:
                with mock.patch("opencopilot.client.resolve_local_router_url", return_value=DEFAULT_LOCAL_ROUTER):
                    cfg = render_client_config(client=client, preset=preset, router="local")
                self.assertEqual(cfg["client"], client)
                self.assertTrue(len(cfg["snippet"]) > 20)

    def test_awdk_config_uses_awdk_not_aither_adk(self) -> None:
        with mock.patch("opencopilot.client.resolve_local_router_url", return_value=DEFAULT_LOCAL_ROUTER):
            cfg = render_client_config(client="awdk", preset="balanced", router="local")
        self.assertIn("pip install awdk", cfg["snippet"])
        self.assertNotIn("aither-adk", cfg["snippet"])

    def test_cursor_emits_valid_json(self) -> None:
        cfg = render_client_config(client="cursor", preset="balanced", router="aitherium")
        parsed = json.loads(cfg["snippet"])
        self.assertEqual(parsed["apiBase"], "https://mcp.aitherium.com/v1")
        self.assertEqual(parsed["openawMcp"], "https://opencopilot.dev/mcp")
        self.assertEqual(parsed["fusionPreset"], "balanced")

    def test_resolve_router_url(self) -> None:
        self.assertEqual(resolve_router_url("aitherium"), "https://mcp.aitherium.com/v1")
        self.assertEqual(resolve_router_url("https://example.test/v1/"), "https://example.test/v1")

    def test_internal_tls_host_and_ssl_context(self) -> None:
        self.assertTrue(_is_internal_tls_host("127.0.0.1"))
        self.assertTrue(_is_internal_tls_host("localhost"))
        self.assertTrue(_is_internal_tls_host("::1"))
        cgnat_peer = ".".join(["100", "64", "0", "3"])  # noqa: FLY002
        self.assertTrue(_is_internal_tls_host(cgnat_peer))
        self.assertFalse(_is_internal_tls_host("api.aitherium.com"))

        self.assertIsNone(_ssl_context_for_url("http://127.0.0.1:8150/health"))
        with mock.patch.dict("os.environ", {}, clear=False):
            ctx = _ssl_context_for_url("https://127.0.0.1:8150/health")
            self.assertIsNotNone(ctx)
            self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)  # type: ignore[union-attr]
        with mock.patch.dict("os.environ", {"AITHER_VERIFY_INTERNAL_TLS": "1"}):
            ctx_strict = _ssl_context_for_url("https://127.0.0.1:8150/health")
            self.assertIsNotNone(ctx_strict)
            self.assertEqual(ctx_strict.verify_mode, ssl.CERT_REQUIRED)  # type: ignore[union-attr]

    def test_probe_router_8150_https_first_then_http_fallback(self) -> None:
        seen_urls: list[str] = []

        def fake_urlopen(req: object, timeout: float = 0.8, context: object = None) -> _FakeResponse:
            url = req.full_url  # type: ignore[attr-defined]
            seen_urls.append(url)
            if url.startswith("https://"):
                raise ssl.SSLError("WRONG_VERSION_NUMBER")
            return _FakeResponse(200, {"ok": True, "service": "aither-fusion-standby"})

        with mock.patch("opencopilot.client.urllib.request.urlopen", side_effect=fake_urlopen):
            res = probe_router_8150()
            resolved = resolve_local_router_url()
        self.assertTrue(seen_urls[0].startswith("https://"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["scheme"], "http")
        self.assertEqual(res["base_url"], "http://127.0.0.1:8150/v1")
        self.assertEqual(resolved, "http://127.0.0.1:8150/v1")

    def test_probe_router_8150_prefers_https_when_live(self) -> None:
        def fake_urlopen(req: object, timeout: float = 0.8, context: object = None) -> _FakeResponse:
            return _FakeResponse(200, {"ok": True, "service": "aither-microscheduler"})

        with mock.patch("opencopilot.client.urllib.request.urlopen", side_effect=fake_urlopen):
            self.assertEqual(resolve_local_router_url(), "https://127.0.0.1:8150/v1")

    def test_probe_endpoint_falls_back_across_8150_schemes(self) -> None:
        def fake_urlopen(req: object, timeout: float = 5.0, context: object = None) -> _FakeResponse:
            url = req.full_url  # type: ignore[attr-defined]
            if url.startswith("https://"):
                raise ssl.SSLError("packet length too long")
            return _FakeResponse(200, {"data": []})

        with mock.patch("opencopilot.client.urllib.request.urlopen", side_effect=fake_urlopen):
            res = probe_endpoint("https://127.0.0.1:8150/v1/models")
        self.assertTrue(res["ok"])
        self.assertEqual(res["url"], "http://127.0.0.1:8150/v1/models")

    def test_cli_version(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"opencopilot {__version__}", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
