"""Moat-Guard CI gate — fails if proprietary AitherOS / Router / Fusion internals or secrets leak."""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

# Proprietary internals, secret patterns, and internal infra markers that MUST NEVER ship in MITNC-1.0 opencopilot.
FORBIDDEN_PATTERNS = [
    re.compile(r"sk-or-v1-[A-Za-z0-9]{12,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"100\.64\.0\.\d+"),
    re.compile(r"192\.168\.\d+\.\d+"),
    re.compile(r"\bAitherMicroScheduler\b"),
    re.compile(r"\bfusion_service\b"),
    re.compile(r"\bFusionPolicyStore\b"),
    re.compile(r"\bAWZEAL_BUSY_NO_THINK\b"),
    re.compile(r"\binteractive[-_]preempt\b"),
    re.compile(r"\bADK_AUTO_EFFORT\b"),
    re.compile(r"\bignis_audit\.py\b"),
    re.compile(r"\bfrom\s+AitherOS\b"),
    re.compile(r"\bimport\s+AitherOS\b"),
    re.compile(r"\bfrom\s+adk\.fusion\b"),
    re.compile(r"\boccupysaas\b", re.IGNORECASE),
    re.compile(r"\bspark\.local\b", re.IGNORECASE),
    re.compile(r"\bdgx[-_]spark\b", re.IGNORECASE),
    re.compile(r"\bawnix0\b", re.IGNORECASE),
    re.compile(r"\bdesktop-wsl\b", re.IGNORECASE),
    re.compile(r"\boptiplex\b", re.IGNORECASE),
    re.compile(r"\bwzns\b", re.IGNORECASE),
    re.compile(r"\bgarg0\b", re.IGNORECASE),
    re.compile(r"\btnt_garg\b", re.IGNORECASE),
    re.compile(r"AitherOS-Fresh"),
    re.compile(r"D:\\aitheros-ui", re.IGNORECASE),
    re.compile(r"D:\\AitherOS-Data", re.IGNORECASE),
    re.compile(r"C:\\AitherOS", re.IGNORECASE),
    re.compile(r"/app/AitherOS/"),
    re.compile(r"aither_secret\.py"),
    re.compile(r"gateway\.aitherium\.com", re.IGNORECASE),
    re.compile(r"shadowbroker\.aitherium\.com", re.IGNORECASE),
    re.compile(r"get\.aitherium\.com", re.IGNORECASE),
    re.compile(r"com\.xikhar", re.IGNORECASE),
]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "dist", "build", ".venv", "venv", ".mypy_cache", ".ruff_cache"}


class TestMoatGuard(unittest.TestCase):
    def test_no_proprietary_leaks_or_secrets(self) -> None:
        violations: list[str] = []
        self_path = pathlib.Path(__file__).resolve()
        for path in REPO_ROOT.rglob("*"):
            if path.is_dir() or any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
                continue
            if path.resolve() == self_path:
                continue
            if path.name == "README.md":
                # README may mention AitherMicroScheduler only as a high-level product pointer;
                # still enforce zero secrets/IPs/imports/owner infra on README.
                text = path.read_text(encoding="utf-8", errors="ignore")
                for pat in FORBIDDEN_PATTERNS[:4] + FORBIDDEN_PATTERNS[11:]:
                    if pat.search(text):
                        violations.append(f"{path.relative_to(REPO_ROOT)} matched {pat.pattern}")
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in FORBIDDEN_PATTERNS:
                if pat.search(text):
                    violations.append(f"{path.relative_to(REPO_ROOT)} matched {pat.pattern}")
        self.assertEqual(violations, [], f"Moat-guard violations found: {violations}")


if __name__ == "__main__":
    unittest.main()
