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
import shlex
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

_DESTRUCTIVE_RM_TARGET_RE = re.compile(r"/+(?:\.{1,2}/?)?|/+\*+|~(?:/+\**)?|\*")
_SHELL_SEP_CHARS = frozenset(";&|()\n`")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_COMMAND_WRAPPERS = frozenset(
    {"sudo", "doas", "env", "command", "builtin", "exec", "nohup", "nice", "ionice", "timeout", "time"}
)


def _strip_matching_quotes(tok: str) -> str:
    while len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        tok = tok[1:-1]
    return tok


def _is_rm_binary(tok: str) -> bool:
    clean = _strip_matching_quotes(tok).lower()
    return clean == "rm" or clean.endswith(("/bin/rm", "/sbin/rm"))


def _tokenize_shell_segments(text: str) -> list[list[str]]:
    cleaned = re.sub(r"\\\r?\n", " ", text)
    segments: list[list[str]] = []
    cur: list[str] = []
    try:
        lex = shlex.shlex(cleaned, posix=True, punctuation_chars=";&|()\n`")
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        lex.commenters = ""
        in_comment = False
        for tok in lex:
            if tok == "\n" or (set(tok) <= _SHELL_SEP_CHARS):
                if "\n" in tok:
                    in_comment = False
                if cur:
                    segments.append(cur)
                    cur = []
                continue
            if in_comment:
                continue
            if tok.startswith("#"):
                in_comment = True
                continue
            if tok in ("{", "}"):
                if cur:
                    segments.append(cur)
                    cur = []
                continue
            cur.append(tok)
        if cur:
            segments.append(cur)
        return segments
    except ValueError:
        for chunk in re.split(r"(?:&&|\|\||[;&|()\n`])", cleaned):
            toks = chunk.split()
            if toks:
                segments.append(toks)
        return segments


def _match_rm_segment(tokens: list[str], *, cmd_pos_only: bool = False) -> str | None:
    if not tokens:
        return None
    if cmd_pos_only:
        idx = 0
        while idx < len(tokens):
            clean = _strip_matching_quotes(tokens[idx])
            if _ENV_ASSIGN_RE.match(clean):
                idx += 1
                continue
            base = clean.rsplit("/", 1)[-1].lower()
            if base in _COMMAND_WRAPPERS:
                idx += 1
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    flag = tokens[idx]
                    idx += 1
                    if flag in ("-u", "-g", "-C") and idx < len(tokens):
                        idx += 1
                continue
            break
        candidate_indices = [idx] if idx < len(tokens) and _is_rm_binary(tokens[idx]) else []
    else:
        candidate_indices = [i for i, tok in enumerate(tokens) if _is_rm_binary(tok)]

    if not candidate_indices:
        return None
    last_r = -1
    last_f = -1
    last_target = -1
    for idx_t, tok in enumerate(tokens):
        clean = _strip_matching_quotes(tok)
        if clean.startswith("--"):
            low = clean.lower()
            if low == "--recursive":
                last_r = idx_t
            elif low == "--force":
                last_f = idx_t
        elif clean.startswith("-") and len(clean) > 1:
            flags = clean[1:]
            if "r" in flags or "R" in flags:
                last_r = idx_t
            if "f" in flags:
                last_f = idx_t
        if _DESTRUCTIVE_RM_TARGET_RE.fullmatch(clean):
            last_target = idx_t
    max_start = min(last_r, last_f, last_target)
    if max_start <= 0:
        return None

    for i in candidate_indices:
        if i >= max_start:
            break
        has_recursive = False
        has_force = False
        end_of_options = False
        targets: list[str] = []
        for raw_arg in tokens[i + 1 :]:
            arg = _strip_matching_quotes(raw_arg)
            if end_of_options:
                targets.append(arg)
            elif arg == "--":
                end_of_options = True
            elif arg.lower() == "--recursive":
                has_recursive = True
            elif arg.lower() == "--force":
                has_force = True
            elif arg.startswith("--"):
                continue
            elif arg.startswith("-") and len(arg) > 1:
                flags = arg[1:]
                if "r" in flags or "R" in flags:
                    has_recursive = True
                if "f" in flags:
                    has_force = True
            else:
                targets.append(arg)
        if has_recursive and has_force:
            for target in targets:
                if _DESTRUCTIVE_RM_TARGET_RE.fullmatch(target):
                    return " ".join(tokens[i:])[:100]
    return None


def _inspect_shell_text_rm(text: str, *, depth: int = 0, cmd_pos_only: bool = False) -> str | None:
    if not text or depth > 2:
        return None
    for seg in _tokenize_shell_segments(text):
        hit = _match_rm_segment(seg, cmd_pos_only=cmd_pos_only)
        if hit:
            return hit
        if depth < 2:
            for tok in seg:
                if any(ch in tok for ch in (" ", "\t", "\n", ";", "&", "|")):
                    nested = _inspect_shell_text_rm(tok, depth=depth + 1, cmd_pos_only=True)
                    if nested:
                        return nested
    return None


_JSON_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_JSON_TOKEN_DELIMS = frozenset(" \t\r\n,]")


def _inspect_deep_json_text_rm(text: str) -> str | None:
    """Single-pass O(N) destructive-rm scan for JSON strings too deeply nested for json.loads()."""
    n = len(text)
    i = 0
    in_flat_arr = False
    expect_val = False
    arr_tokens: list[str] = []

    while i < n:
        ch = text[i]
        if ch in (" ", "\t", "\r", "\n"):
            i += 1
            continue
        if ch == '"':
            j = i + 1
            has_escape = False
            while j < n:
                c = text[j]
                if c == "\\":
                    has_escape = True
                    j += 2
                    continue
                if c == '"':
                    break
                j += 1
            if j >= n:
                # Unclosed string literal: stop immediately in O(N) time.
                break
            raw_end = j + 1
            decoded: str | None
            if has_escape:
                try:
                    val = json.loads(text[i:raw_end])
                    decoded = val if isinstance(val, str) else None
                except (ValueError, RecursionError):
                    decoded = None
            else:
                decoded = text[i + 1 : j]
            i = raw_end
            if decoded is not None:
                low = decoded.lower()
                r_pos = low.find("r")
                if r_pos != -1 and "m" in low[r_pos + 1 :]:
                    hit = _inspect_shell_text_rm(decoded)
                    if hit:
                        return hit
                if in_flat_arr:
                    if expect_val:
                        arr_tokens.append(decoded)
                        expect_val = False
                    else:
                        in_flat_arr = False
                        arr_tokens.clear()
            elif in_flat_arr:
                in_flat_arr = False
                arr_tokens.clear()
            continue
        if ch == "[":
            in_flat_arr = True
            expect_val = True
            arr_tokens.clear()
            i += 1
            continue
        if ch == ",":
            if in_flat_arr:
                if not expect_val:
                    expect_val = True
                else:
                    in_flat_arr = False
                    arr_tokens.clear()
            i += 1
            continue
        if ch == "]":
            if in_flat_arr:
                if not expect_val and arr_tokens:
                    hit = _match_rm_segment(arr_tokens)
                    if hit:
                        return hit
                in_flat_arr = False
                arr_tokens.clear()
            i += 1
            continue
        if in_flat_arr and expect_val:
            if ch == "t" and text.startswith("true", i) and (i + 4 == n or text[i + 4] in _JSON_TOKEN_DELIMS):
                arr_tokens.append("True")
                expect_val = False
                i += 4
                continue
            if ch == "f" and text.startswith("false", i) and (i + 5 == n or text[i + 5] in _JSON_TOKEN_DELIMS):
                arr_tokens.append("False")
                expect_val = False
                i += 5
                continue
            if ch == "-" or ("0" <= ch <= "9"):
                m = _JSON_NUMBER_RE.match(text, i)
                if m is not None:
                    end_pos = m.end()
                    if end_pos == n or text[end_pos] in _JSON_TOKEN_DELIMS:
                        num_raw = m.group(0)
                        if "." in num_raw or "e" in num_raw or "E" in num_raw:
                            try:
                                num_tok: str | None = str(float(num_raw))
                            except ValueError:
                                num_tok = None
                        else:
                            # Fast path matching json.loads(..., parse_int=lambda _s: 0).
                            num_tok = "0"
                        if num_tok is not None:
                            arr_tokens.append(num_tok)
                            expect_val = False
                            i = end_pos
                            continue
                    in_flat_arr = False
                    arr_tokens.clear()
                    i = end_pos
                    continue
        if in_flat_arr:
            in_flat_arr = False
            arr_tokens.clear()
        i += 1
    return None


def _inspect_value_rm(val: Any) -> str | None:
    stack: list[Any] = [val]
    seen_containers: set[int] = set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            stripped = cur.lstrip()
            if stripped.startswith(("{", "[")):
                parsed: Any = None
                hit_recursion = False
                try:
                    parsed = json.loads(cur, parse_int=lambda _s: 0)
                except ValueError:
                    parsed = None
                except RecursionError:
                    parsed = None
                    hit_recursion = True
                if parsed is not None:
                    stack.append(parsed)
                elif hit_recursion:
                    deep_hit = _inspect_deep_json_text_rm(cur)
                    if deep_hit:
                        return deep_hit
            hit = _inspect_shell_text_rm(cur)
            if hit:
                return hit
        elif isinstance(cur, dict):
            cid = id(cur)
            if cid in seen_containers:
                continue
            seen_containers.add(cid)
            stack.extend(reversed(list(cur.values())))
        elif isinstance(cur, (list, tuple)):
            cid = id(cur)
            if cid in seen_containers:
                continue
            seen_containers.add(cid)
            if cur and all(isinstance(x, (str, int, float, bool)) for x in cur):
                tokens = [str(x) for x in cur]
                hit = _match_rm_segment(tokens)
                if hit:
                    return hit
            stack.extend(reversed(cur))
    return None


def _serialize_arguments_safe(arguments: Any) -> str:
    if isinstance(arguments, str):
        return arguments
    try:
        return json.dumps(arguments, sort_keys=True)
    except (RecursionError, TypeError, ValueError):
        parts: list[str] = []
        stack: list[Any] = [arguments]
        seen: set[int] = set()
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                cid = id(cur)
                if cid in seen:
                    continue
                seen.add(cid)
                for k, v in reversed(list(cur.items())):
                    stack.append(v)
                    stack.append(k)
            elif isinstance(cur, (list, tuple)):
                cid = id(cur)
                if cid in seen:
                    continue
                seen.add(cid)
                stack.extend(reversed(cur))
            elif cur is not None:
                parts.append(str(cur))
        return "\n".join(parts)


def find_destructive_rm(payload: Any) -> str | None:
    """Detect destructive recursive+force rm targeting root, home, or wildcard."""
    return _inspect_value_rm(payload)


DANGEROUS_TOOL_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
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
    serialized = _serialize_arguments_safe(arguments)
    matches: list[dict] = []
    max_risk = 0.0

    rm_hit = find_destructive_rm(arguments)
    if rm_hit:
        max_risk = max(max_risk, 0.95)
        matches.append(
            {
                "rule_id": "OCS-TOOL-001",
                "tool": tool_name,
                "reason": "Destructive root filesystem wipe",
                "snippet": rm_hit[:100],
            }
        )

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
