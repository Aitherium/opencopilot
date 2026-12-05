"""Unit tests for OpenCopilot CLI & config generator."""

from __future__ import annotations

import json
import unittest

from opencopilot.client import PRESETS, render_client_config, resolve_router_url


class TestOpenCopilotClient(unittest.TestCase):
    def test_all_clients_render_cleanly(self) -> None:
        for client in ("awdk", "claude_code", "codex", "cursor", "openaw_mcp", "discord"):
            for preset in PRESETS:
                cfg = render_client_config(client=client, preset=preset, router="local")
                self.assertEqual(cfg["client"], client)
                self.assertTrue(len(cfg["snippet"]) > 20)

    def test_cursor_emits_valid_json(self) -> None:
        cfg = render_client_config(client="cursor", preset="balanced", router="aitherium")
        parsed = json.loads(cfg["snippet"])
        self.assertEqual(parsed["apiBase"], "https://api.aitherium.com/v1")
        self.assertEqual(parsed["openawMcp"], "https://opencopilot.dev/mcp")
        self.assertEqual(parsed["fusionPreset"], "balanced")

    def test_resolve_router_url(self) -> None:
        self.assertEqual(resolve_router_url("aitherium"), "https://api.aitherium.com/v1")
        self.assertEqual(resolve_router_url("https://example.test/v1/"), "https://example.test/v1")


if __name__ == "__main__":
    unittest.main()
