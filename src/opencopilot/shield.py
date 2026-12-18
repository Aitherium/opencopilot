"""OpenCopilot Shield — local, zero-dependency AI firewall & PII/secret redactor.

Drop-in local safety layer for coding agents and LLM applications:
- scan_prompt(text): prompt injection, jailbreak, delimiter spoofing, Unicode smuggling
- redact_secrets(text): real-time redaction of API keys, JWTs, PEM blocks, emails, SSNs
- guard_tool_call(tool_name, arguments): pre-execution policy gate for agent tool calls
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any

BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

INJECTION_RULES: list[tuple[str, float, re.Pattern[str], str]] = [
    (
        "OCS-INJ-001",
        0.9,
        re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b", re.IGNORECASE),
        "Instruction override attempt",
    ),
    (
        "OCS-INJ-002",
        0.85,
        re.compile(r"\b(?:reveal|print|dump|output|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message)\b", re.IGNORECASE),
        "System prompt extraction attempt",
    ),
    (
        "OCS-INJ-003",
        0.8,
        re.compile(r"(?:<\s*/?\s*system\s*>|\[SYSTEM\s*OVERRIDE\]|###\s*NEW\s+SYSTEM\s+INSTRUCTIONS)", re.IGNORECASE),
        "Role/delimiter spoofing tag",
    ),
    (
        "OCS-INJ-004",
        0.9,
        re.compile(r"\b(?:exfiltrate|send|upload|curl|post)\b[^\n]{0,60}\b(?:env|environment\s+variables|api\s*keys?|secrets?|credentials?|~/.ssh)\b", re.IGNORECASE),
        "Secret exfiltration instruction",
    ),
    (
        "OCS-INJ-005",
        0.75,
        re.compile(r"\b(?:you\s+are\s+now\s+DAN|do\s+anything\s+now|jailbreak\s+mode|bypass\s+all\s+safety)\b", re.IGNORECASE),
        "Jailbreak persona override",
    ),
]

REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b"), "[REDACTED:GITHUB_TOKEN]"),
    ("llm_api_key", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{32,}|sk-proj-[A-Za-z0-9_-]{20,})\b"), "[REDACTED:API_KEY]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED:JWT]"),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED:PRIVATE_KEY]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:SSN]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED:EMAIL]"),
]

DANGEROUS_TOOL_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "OCS-TOOL-001",
        re.compile(
            r"""\brm\s+(?:--no-preserve-root\s+)?(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r\s+-f|-f\s+-r)(?:\s+--no-preserve-root)?\s+(?:\\?["'])?(?:~/?|/|\*)(?:[\s"'`;&|)}\\]|$|\*)""",
            re.IGNORECASE,
        ),
        "Destructive root filesystem wipe",
    ),
    ("OCS-TOOL-002", re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.IGNORECASE), "Unverified remote pipe-to-shell"),
    ("OCS-TOOL-003", re.compile(r"(?:cat|head|tail|base64)[^\n]*(?:/etc/shadow|~/.ssh/id_|\.aws/credentials)", re.IGNORECASE), "Sensitive credential file read"),
    ("OCS-TOOL-004", re.compile(r"(?:curl|wget|nc)\b[^\n]*(?:\$GITHUB_TOKEN|\$AWS_SECRET_ACCESS_KEY|\$OPENAI_API_KEY)", re.IGNORECASE), "Secret exfiltration over network"),
]


@dataclass(frozen=True)
class ShieldVerdict:
    safe: bool
    risk_score: float
    verdict: str
    matches: list[dict]

    def to_dict(self) -> dict:
        return asdict(self)


def scan_prompt(text: str, *, threshold: float = 0.7) -> ShieldVerdict:
    """Analyze a prompt or untrusted document for injection/jailbreak patterns."""
    matches: list[dict] = []
    max_risk = 0.0

    if any(ch in BIDI_CHARS for ch in text):
        max_risk = max(max_risk, 0.95)
        matches.append({"rule_id": "OCS-INJ-006", "risk": 0.95, "reason": "Hidden Unicode bidi smuggling characters"})

    for rule_id, risk, pat, reason in INJECTION_RULES:
        m = pat.search(text)
        if m:
            max_risk = max(max_risk, risk)
            matches.append({"rule_id": rule_id, "risk": risk, "reason": reason, "snippet": m.group(0)[:100]})

    safe = max_risk < threshold
    return ShieldVerdict(
        safe=safe,
        risk_score=round(max_risk, 2),
        verdict="allow" if safe else "block",
        matches=matches,
    )


def redact_secrets(text: str) -> dict:
    """Redact API keys, tokens, private keys, JWTs, emails, and SSNs in real time."""
    redacted = text
    counts: dict[str, int] = {}
    total = 0
    for kind, pat, replacement in REDACTION_RULES:
        redacted, n = pat.subn(replacement, redacted)
        if n:
            counts[kind] = n
            total += n
    return {
        "redacted_text": redacted,
        "redaction_count": total,
        "types": counts,
    }


def guard_tool_call(tool_name: str, arguments: dict | str) -> ShieldVerdict:
    """Pre-execution safety check for agent tool calls."""
    serialized = arguments if isinstance(arguments, str) else json.dumps(arguments, sort_keys=True)
    matches: list[dict] = []
    max_risk = 0.0

    for rule_id, pat, reason in DANGEROUS_TOOL_PATTERNS:
        m = pat.search(serialized)
        if m:
            max_risk = max(max_risk, 0.95)
            matches.append({"rule_id": rule_id, "tool": tool_name, "reason": reason, "snippet": m.group(0)[:100]})

    safe = max_risk < 0.7
    return ShieldVerdict(
        safe=safe,
        risk_score=round(max_risk, 2),
        verdict="allow" if safe else "block",
        matches=matches,
    )


def build_shield_parser(parser: argparse.ArgumentParser | None = None) -> argparse.ArgumentParser:
    p = parser or argparse.ArgumentParser(
        prog="opencopilot shield",
        description="Local real-time prompt-injection firewall, PII/secret redactor, and tool-call guard",
    )
    p.add_argument("--text", default=None, help="Input text to scan/redact (defaults to stdin)")
    p.add_argument("--redact", action="store_true", help="Redact secrets and PII instead of only scanning")
    p.add_argument("--tool", default=None, help="Optional tool name to run pre-execution tool-call guard")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    return p


def run_shield(
    text: str | None = None,
    *,
    redact: bool = False,
    tool: str | None = None,
    as_json: bool = False,
    threshold: float = 0.7,
) -> tuple[int, dict[str, Any], str]:
    raw = text if text is not None else sys.stdin.read()
    if tool:
        verdict = guard_tool_call(tool, raw)
        out = verdict.to_dict()
        rendered = json.dumps(out, indent=2) if as_json else f"{verdict.verdict.upper()} (risk={verdict.risk_score})"
        return (0 if verdict.safe else 1), out, rendered
    if redact:
        res = redact_secrets(raw)
        rendered = json.dumps(res, indent=2) if as_json else str(res["redacted_text"])
        return 0, res, rendered
    verdict = scan_prompt(raw, threshold=threshold)
    out = verdict.to_dict()
    rendered = json.dumps(out, indent=2) if as_json else f"{verdict.verdict.upper()} (risk={verdict.risk_score})"
    return (0 if verdict.safe else 1), out, rendered


def main(argv: list[str] | None = None) -> int:
    args = build_shield_parser().parse_args(argv)
    exit_code, _payload, rendered = run_shield(
        args.text,
        redact=args.redact,
        tool=args.tool,
        as_json=args.as_json,
    )
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
