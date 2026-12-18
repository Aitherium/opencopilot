"""Validation tests for the drop-in OpenCopilot Empirical PR Verification GitHub Action."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = REPO_ROOT / ".github" / "actions" / "verify-pr" / "action.yml"
DOC_PATH = REPO_ROOT / "docs" / "verify-pr-action.md"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "empirical-verify.yml"


def _parse_action_yaml(text: str) -> dict[str, object]:
    """Parse action.yml with PyYAML if installed, else a minimal stdlib section parser."""
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(text)
        assert isinstance(loaded, dict)
        return loaded
    except ImportError:
        pass

    # Minimal stdlib structural parser for top-level keys, inputs, outputs, and runs.using
    data: dict[str, object] = {"inputs": {}, "outputs": {}, "runs": {}}
    section: str | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            if key in ("inputs", "outputs", "runs"):
                section = key
            else:
                section = None
                data[key] = val
        elif section in ("inputs", "outputs") and re.match(r"^  [A-Za-z0-9_-]+:\s*$", line):
            sub_key = line.strip().rstrip(":")
            sec_map = data[section]
            assert isinstance(sec_map, dict)
            sec_map[sub_key] = {}
        elif section == "runs" and line.startswith("  using:"):
            runs_map = data["runs"]
            assert isinstance(runs_map, dict)
            runs_map["using"] = line.split(":", 1)[1].strip().strip("\"'")
    return data


def test_verify_pr_action_parses_and_declares_required_interface() -> None:
    assert ACTION_PATH.is_file(), f"Missing {ACTION_PATH}"
    text = ACTION_PATH.read_text(encoding="utf-8")
    parsed = _parse_action_yaml(text)

    assert parsed["name"] == "OpenCopilot Empirical PR Verification"
    runs = parsed["runs"]
    assert isinstance(runs, dict)
    assert runs["using"] == "composite"

    inputs = parsed["inputs"]
    assert isinstance(inputs, dict)
    for req_input in ("path", "fail-on", "candidates-json", "enable-fuzz"):
        assert req_input in inputs, f"Missing required input: {req_input}"

    outputs = parsed["outputs"]
    assert isinstance(outputs, dict)
    for req_output in ("verdict", "attestation", "receipt-trailer"):
        assert req_output in outputs, f"Missing required output: {req_output}"


def test_verify_pr_action_steps_security_and_commands() -> None:
    text = ACTION_PATH.read_text(encoding="utf-8")

    # Installs openaw-copilot and runs guard + bricks verify + bricks attest
    assert "openaw-copilot" in text
    assert "opencopilot guard" in text
    assert "bricks verify" in text
    assert "opencopilot bricks attest" in text
    assert "GITHUB_STEP_SUMMARY" in text
    assert "GITHUB_OUTPUT" in text

    # Security: never directly interpolate GitHub expression syntax inside run: shell blocks
    in_run_block = False
    run_indent = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if re.match(r"^\s*run:\s*\|", line):
            in_run_block = True
            run_indent = indent
            continue
        if in_run_block:
            if stripped and indent <= run_indent:
                in_run_block = False
            else:
                assert "${{" not in line, (
                    f"Direct GitHub expression interpolation inside run block at line {lineno}: {line}"
                )


def test_verify_pr_action_docs_quickstart() -> None:
    assert DOC_PATH.is_file(), f"Missing {DOC_PATH}"
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert "uses: Aitherium/opencopilot/.github/actions/verify-pr@main" in doc
    for field in ("path", "fail-on", "candidates-json", "enable-fuzz", "verdict", "attestation", "receipt-trailer"):
        assert field in doc


def test_empirical_verify_workflow_dogfoods_verify_pr_action() -> None:
    assert WORKFLOW_PATH.is_file(), f"Missing {WORKFLOW_PATH}"
    text = WORKFLOW_PATH.read_text(encoding="utf-8")

    # Parse cleanly with PyYAML when available, else verify structural YAML keys
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(text)
        assert isinstance(loaded, dict)
        assert loaded.get("name")
        triggers = loaded.get("on", loaded.get(True))
        assert isinstance(triggers, dict)
        assert "pull_request" in triggers
        assert "push" in triggers
        jobs = loaded.get("jobs")
        assert isinstance(jobs, dict) and len(jobs) >= 1
    except ImportError:
        assert re.search(r"^name:\s+\S+", text, re.MULTILINE)
        assert re.search(r"^on:\s*$", text, re.MULTILINE)
        assert "pull_request:" in text
        assert "branches: [main]" in text
        assert re.search(r"^jobs:\s*$", text, re.MULTILINE)

    assert "uses: ./.github/actions/verify-pr" in text
    assert "opencopilot guard" in text
    assert "opencopilot bricks verify" in text
    assert "--tree" in text
    assert "opencopilot bricks attest" in text
