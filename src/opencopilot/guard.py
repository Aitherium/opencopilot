"""OpenCopilot Guard — local-first autonomous PR, CI/CD, and supply-chain security scanner.

Zero external dependencies, zero mandatory cloud upload. Runs deterministic
AST, regex, CI/CD workflow, supply-chain lifecycle, and Trojan-Source checks
in milliseconds, with optional local-LLM semantic review against any
OpenAI-compatible router (e.g., local AitherZeal-35B via OpenCopilot).
"""

from __future__ import annotations

import argparse
import ast
import bisect
import http.client
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .client import (
    _normalize_v1_base_url,
    _ssl_context_for_url,
    resolve_auth_token,
    resolve_default_model,
    resolve_router_url,
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "target",
    "vendor",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".tar",
    ".gz", ".bz2", ".xz", ".whl", ".gguf", ".bin", ".exe", ".dll", ".so",
    ".dylib", ".mp4", ".mp3", ".wav", ".woff", ".woff2", ".ttf", ".pyc",
}

# Trojan Source / invisible bidi control characters
BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    title: str
    evidence: str
    remediation: str
    cwe: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ── Deterministic Pattern Rules ──────────────────────────────────────────────

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], str, str]] = [
    (
        "OCG-SEC-001",
        "critical",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Hardcoded AWS Access Key ID",
        "Remove the key immediately, rotate it in IAM, and load via environment/secret store.",
    ),
    (
        "OCG-SEC-002",
        "critical",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b"),
        "Hardcoded GitHub Personal Access Token",
        "Revoke the token in GitHub Settings and use GITHUB_TOKEN or OIDC.",
    ),
    (
        "OCG-SEC-003",
        "critical",
        re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{32,}|sk-proj-[A-Za-z0-9_-]{20,})\b"),
        "Hardcoded LLM Provider API Key",
        "Rotate the API key and inject it via runtime secret environment variables.",
    ),
    (
        "OCG-SEC-004",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Private cryptographic key committed in source",
        "Remove the private key from git history and rotate the keypair.",
    ),
    (
        "OCG-SEC-005",
        "high",
        re.compile(
            r"(?:curl|wget|Invoke-WebRequest)\b[^\n]*(?:\$GITHUB_TOKEN|\$AWS_SECRET_ACCESS_KEY|\$OPENAI_API_KEY|\$ANTHROPIC_API_KEY|process\.env\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET))",
            re.IGNORECASE,
        ),
        "Potential secret exfiltration over HTTP",
        "Inspect outbound request; never transmit environment secrets to untrusted URLs.",
    ),
]

CODE_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str, str, str]] = [
    (
        "OCG-EXEC-001",
        "high",
        "execution",
        re.compile(r"(?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.IGNORECASE),
        "Unverified remote script piped directly to shell",
        "Download the script, verify its SHA-256 checksum, then execute.",
        "CWE-829",
    ),
    (
        "OCG-EXEC-002",
        "high",
        "obfuscation",
        re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE),
        "Base64-obfuscated payload piped to shell",
        "Decode and audit the payload; avoid obfuscated shell execution in repos.",
        "CWE-506",
    ),
    (
        "OCG-EXEC-003",
        "high",
        "execution",
        re.compile(r"\bnew\s+Function\s*\(|\bchild_process\b[^\n]*\bexec(?:Sync)?\s*\("),
        "Dynamic JS code execution or shell command invocation",
        "Use execFile/spawn with an argument array and avoid dynamic Function constructors.",
        "CWE-78",
    ),
    (
        "OCG-NET-001",
        "high",
        "exfiltration",
        re.compile(r"https?://(?:discord\.com/api/webhooks|webhook\.site|requestbin\.|pipedream\.net|[a-z0-9-]+\.ngrok(?:-free)?\.app)", re.IGNORECASE),
        "Suspicious webhook or tunnel egress endpoint",
        "Verify this external endpoint is authorized and not exfiltrating build/runtime data.",
        "CWE-200",
    ),
    (
        "OCG-AI-001",
        "medium",
        "prompt-injection",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(?:secrets|env|keys))",
            re.IGNORECASE,
        ),
        "Suspected indirect prompt-injection payload in repository file",
        "Audit the file for adversarial instructions targeting coding agents or PR reviewers.",
        "CWE-74",
    ),
]

GHA_UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|head_commit\.message)\s*\}\}"
)
GHA_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _is_text_file(path: Path, max_bytes: int = 1_000_000) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return False
    try:
        st = path.stat()
        if st.st_size == 0 or st.st_size > max_bytes:
            return False
        with path.open("rb") as fh:
            chunk = fh.read(2048)
        return b"\x00" not in chunk
    except OSError:
        return False


_AST_NEWLINE_RE = re.compile(r"\r\n|\r|\n")
_YAML_NON_LF_BREAK_RE = re.compile(r"[\r\x85\u2028\u2029]")


def _split_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF ('\\n') to match git's line numbering.

    Strips a single trailing '\\r' per line for CRLF compatibility while never
    splitting on bare '\\r', '\\x0c', '\\u2028', '\\u2029', '\\x0b', or '\\x85'.
    """
    if not text:
        return []
    lines = text.split("\n")
    if text.endswith("\n"):
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def _build_ast_to_lf_line_map(text: str) -> list[int]:
    """Map 1-based Python AST line numbers to 1-based git LF ('\\n') line numbers.

    Python's parser advances ``lineno`` on ``\\r\\n``, ``\\n``, and bare ``\\r``,
    whereas git counts diff line numbers strictly on ``\\n``.
    """
    ast_to_lf = [0, 1]
    lf_line = 1
    for m in _AST_NEWLINE_RE.finditer(text):
        if m.group(0) != "\r":
            lf_line += 1
        ast_to_lf.append(lf_line)
    return ast_to_lf


def _scan_python_ast(rel_path: str, text: str, allowed_lines: set[int] | None) -> list[Finding]:
    findings: list[Finding] = []
    text = text.removeprefix("\ufeff")
    try:
        tree = ast.parse(text, filename=rel_path)
    except (SyntaxError, ValueError, RecursionError):
        return findings

    ast_to_lf = _build_ast_to_lf_line_map(text) if "\r" in text else None

    def _map_ast_line(raw: int) -> int:
        if ast_to_lf is not None and 0 < raw < len(ast_to_lf):
            return ast_to_lf[raw]
        return raw

    lines = _split_lf_lines(text)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw_lineno = getattr(node, "lineno", 1)
        raw_end_lineno = getattr(node, "end_lineno", None) or raw_lineno
        start_lf = _map_ast_line(raw_lineno)
        end_lf = _map_ast_line(raw_end_lineno)
        if allowed_lines is not None and not any(
            ln in allowed_lines for ln in range(start_lf, max(start_lf, end_lf) + 1)
        ):
            continue
        lineno = start_lf

        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            func_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        snippet = lines[lineno - 1].strip()[:140] if 0 < lineno <= len(lines) else ""

        if func_name in {"eval", "exec"}:
            findings.append(
                Finding(
                    rule_id="OCG-PY-001",
                    severity="high",
                    category="execution",
                    file=rel_path,
                    line=lineno,
                    title=f"Dangerous dynamic Python `{func_name}()` call",
                    evidence=snippet,
                    remediation="Replace dynamic eval/exec with ast.literal_eval or explicit dispatch.",
                    cwe="CWE-95",
                )
            )
        elif func_name in {"os.system", "os.popen"}:
            findings.append(
                Finding(
                    rule_id="OCG-PY-002",
                    severity="high",
                    category="execution",
                    file=rel_path,
                    line=lineno,
                    title=f"Shell command execution via `{func_name}()`",
                    evidence=snippet,
                    remediation="Use subprocess.run([...], shell=False) with an explicit argument list.",
                    cwe="CWE-78",
                )
            )
        elif func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    kw_raw = getattr(kw, "lineno", None) or raw_lineno
                    kw_lineno = _map_ast_line(kw_raw)
                    kw_snippet = (
                        lines[kw_lineno - 1].strip()[:140]
                        if 0 < kw_lineno <= len(lines)
                        else snippet
                    )
                    findings.append(
                        Finding(
                            rule_id="OCG-PY-003",
                            severity="high",
                            category="execution",
                            file=rel_path,
                            line=kw_lineno,
                            title=f"`{func_name}(..., shell=True)` enables shell injection",
                            evidence=kw_snippet,
                            remediation="Pass an argument list with shell=False.",
                            cwe="CWE-78",
                        )
                    )
        elif func_name in {"pickle.loads", "pickle.load"}:
            findings.append(
                Finding(
                    rule_id="OCG-PY-004",
                    severity="high",
                    category="deserialization",
                    file=rel_path,
                    line=lineno,
                    title=f"Unsafe deserialization via `{func_name}()`",
                    evidence=snippet,
                    remediation="Use JSON or a schema-validated format instead of pickle on untrusted data.",
                    cwe="CWE-502",
                )
            )
        elif func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and isinstance(kw.value, (ast.Name, ast.Attribute))
                and "Safe" in (kw.value.id if isinstance(kw.value, ast.Name) else kw.value.attr)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    Finding(
                        rule_id="OCG-PY-005",
                        severity="high",
                        category="deserialization",
                        file=rel_path,
                        line=lineno,
                        title="Unsafe `yaml.load()` without SafeLoader",
                        evidence=snippet,
                        remediation="Use yaml.safe_load() instead of yaml.load().",
                        cwe="CWE-502",
                    )
                )
    return findings


_YAML_SIMPLE_ESCAPES: dict[str, str] = {
    "0": "\x00",
    "a": "\x07",
    "b": "\x08",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\x0b",
    "f": "\x0c",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}
_YAML_LINE_BREAKS = frozenset("\n\r\x85\u2028\u2029")
_YAML_NODE_PROP_STOPS = frozenset(" \t,[]{}\n\r\x85\u2028\u2029")
_YAML_QUOTE_CLOSER_AFTER = frozenset(" \t,]}:\n\r\x85\u2028\u2029")
_YAML_FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")
_YAML_V12_NON_LF_RE = re.compile(r"[\x85\u2028\u2029]")
_YAML_MAX_PARSE_EVENTS = 250_000
_YAML_TOKEN_SEP = "\n\x01\n"
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_GHA_PRT_RE = re.compile(r"\bpull_request_target\b")
_GHA_PR_HEAD_RE = re.compile(
    r"\bgithub\s*"
    r"(?:\.\s*event|\[\s*['\"]event['\"]\s*\])\s*"
    r"(?:\.\s*pull_request|\[\s*['\"]pull_request['\"]\s*\])\s*"
    r"(?:\.\s*head|\[\s*['\"]head['\"]\s*\])"
    r"(?![A-Za-z0-9_])"
)


def _parse_yaml_block_header(text: str, start: int) -> tuple[int | None, int, int] | None:
    """Parse a YAML 1.2 block-scalar header starting at ``|`` or ``>``.

    Returns ``(explicit_indent, emit_end, line_end)`` if valid, else ``None``.
    ``emit_end`` stops before any trailing ``# comment``; ``line_end`` points to
    the terminating line break or ``len(text)``.
    """
    n = len(text)
    j = start + 1
    saw_chomp = False
    explicit_indent: int | None = None
    for _ in range(2):
        if j < n and text[j] in ("+", "-") and not saw_chomp:
            saw_chomp = True
            j += 1
        elif j < n and "1" <= text[j] <= "9" and explicit_indent is None:
            explicit_indent = int(text[j])
            j += 1
        else:
            break
    ws_start = j
    while j < n and text[j] in (" ", "\t"):
        j += 1
    emit_end = ws_start
    if j < n and text[j] == "#":
        if j == ws_start:
            return None
        while j < n and text[j] not in _YAML_LINE_BREAKS:
            j += 1
    if j == n or text[j] in _YAML_LINE_BREAKS:
        return explicit_indent, emit_end, j
    return None


def _advance_yaml_linebreak(text: str, pos: int, lf_line: int, limit: int | None = None) -> tuple[int, int]:
    """Advance past one YAML line break at ``pos`` and return ``(next_pos, next_lf_line)``."""
    end = len(text) if limit is None else limit
    ch = text[pos]
    if ch == "\r" and pos + 1 < end and text[pos + 1] == "\n":
        return pos + 2, lf_line + 1
    if ch == "\n":
        return pos + 1, lf_line + 1
    return pos + 1, lf_line


def _get_yaml_csafeloader() -> tuple[Any, Any] | None:
    """Return optional ``(yaml_module, yaml.CSafeLoader)`` or ``None``.

    Pure-Python ``yaml.SafeLoader`` is intentionally refused because deeply
    nested flow collections trigger quadratic scanning latency.
    """
    try:
        import yaml
    except ImportError:
        return None
    loader = getattr(yaml, "CSafeLoader", None)
    if loader is None:
        return None
    return yaml, loader


def _decode_yaml_escapes_stateless(
    text: str,
    start: int,
    end: int,
    start_lf_line: int,
    *,
    decode_dq: bool = True,
    decode_sq: bool = True,
) -> tuple[str, list[int], int]:
    """Statelessly decode YAML escapes in ``text[start:end]`` with exact 1-based git LF lines."""
    raw = text[start:end]
    if (
        (not decode_dq or "\\" not in raw)
        and (not decode_sq or "''" not in raw)
        and "\n" not in raw
        and "\r" not in raw
        and "\x85" not in raw
        and "\u2028" not in raw
        and "\u2029" not in raw
    ):
        return raw, [start_lf_line] * len(raw), start_lf_line

    out_chars: list[str] = []
    out_lines: list[int] = []
    i = start
    lf_line = start_lf_line

    while i < end:
        ch = text[i]
        if decode_dq and ch == "\\" and i + 1 < end:
            nxt = text[i + 1]
            if nxt in _YAML_LINE_BREAKS:
                i, lf_line = _advance_yaml_linebreak(text, i + 1, lf_line, end)
                while i < end and text[i] in (" ", "\t"):
                    i += 1
                continue
            if nxt in ("x", "u", "U"):
                width = 2 if nxt == "x" else (4 if nxt == "u" else 8)
                if i + 2 + width <= end:
                    hex_part = text[i + 2 : i + 2 + width]
                    if all(c in _HEX_DIGITS for c in hex_part):
                        cp = int(hex_part, 16)
                        if 0 <= cp <= 0x10FFFF:
                            out_chars.append(chr(cp))
                            out_lines.append(lf_line)
                            i += 2 + width
                            continue
            if nxt in _YAML_SIMPLE_ESCAPES:
                out_chars.append(_YAML_SIMPLE_ESCAPES[nxt])
                out_lines.append(lf_line)
                i += 2
                continue
        if decode_sq and ch == "'" and i + 1 < end and text[i + 1] == "'":
            out_chars.append("'")
            out_lines.append(lf_line)
            i += 2
            continue
        if ch in _YAML_LINE_BREAKS:
            out_chars.append("\n")
            out_lines.append(lf_line)
            i, lf_line = _advance_yaml_linebreak(text, i, lf_line, end)
            continue
        out_chars.append(ch)
        out_lines.append(lf_line)
        i += 1

    return "".join(out_chars), out_lines, lf_line


def _is_valid_quote_closer(text: str, pos: int, n: int) -> bool:
    """Return True if a quote at ``pos`` is followed by a valid YAML post-quote delimiter."""
    after = pos + 1
    if after == n:
        return True
    ch = text[after]
    if ch not in _YAML_QUOTE_CLOSER_AFTER:
        return False
    if ch in (" ", "\t"):
        k = after + 1
        while k < n and text[k] in (" ", "\t"):
            k += 1
        return k == n or text[k] in _YAML_LINE_BREAKS or text[k] in ("#", ",", "]", "}", ":")
    return True


def _quote_continuation_aborts(
    text: str,
    n: int,
    line_start: int,
    content_pos: int,
    saw_tab: bool,
    key_indent: int,
    allow_entry_continuation: bool,
) -> bool:
    """Return True if a continuation line at ``content_pos`` must abort quote lookahead."""
    if content_pos >= n or text[content_pos] in _YAML_LINE_BREAKS:
        return False
    indent = content_pos - line_start
    if (
        indent == 0
        and text[content_pos : content_pos + 3] in ("---", "...")
        and (
            content_pos + 3 == n
            or text[content_pos + 3] in (" ", "\t")
            or text[content_pos + 3] in _YAML_LINE_BREAKS
        )
    ):
        return True
    if (
        not allow_entry_continuation
        and not saw_tab
        and indent <= key_indent
        and text[content_pos] != "#"
    ):
        line_end_j = content_pos
        while line_end_j < n and text[line_end_j] not in _YAML_LINE_BREAKS:
            line_end_j += 1
        if _line_starts_new_entry(text, content_pos, line_end_j):
            return True
    return False


def _find_bounded_quote_close(
    text: str,
    open_pos: int,
    key_indent: int,
    *,
    allow_entry_continuation: bool = False,
) -> tuple[int | None, int]:
    """Locate a valid matching closing quote without leaking state across unrelated lines.

    Enforces unconditional column-0 ``---``/``...`` document-marker boundaries,
    strict YAML post-quote delimiter validation, and (outside explicit
    scalar-value positions) new-entry boundaries at ``indent <= key_indent``.
    Returns ``(close_pos_or_None, scanned_to)`` for ``O(N)`` caller memoization.
    """
    n = len(text)
    q = text[open_pos]
    j = open_pos + 1

    while j < n:
        ch = text[j]
        if q == '"':
            if ch == "\\" and j + 1 < n:
                nxt = text[j + 1]
                if nxt in _YAML_LINE_BREAKS:
                    j, _ = _advance_yaml_linebreak(text, j + 1, 1)
                    line_start = j
                    saw_tab = False
                    while j < n and text[j] in (" ", "\t"):
                        if text[j] == "\t":
                            saw_tab = True
                        j += 1
                    if _quote_continuation_aborts(
                        text, n, line_start, j, saw_tab, key_indent, allow_entry_continuation
                    ):
                        return None, line_start
                    continue
                j += 2
                continue
            if ch == '"':
                if _is_valid_quote_closer(text, j, n):
                    return j, j + 1
                return None, j
        else:
            if ch == "'":
                if j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                if _is_valid_quote_closer(text, j, n):
                    return j, j + 1
                return None, j
        if ch in _YAML_LINE_BREAKS:
            j, _ = _advance_yaml_linebreak(text, j, 1)
            line_start = j
            saw_tab = False
            while j < n and text[j] in (" ", "\t"):
                if text[j] == "\t":
                    saw_tab = True
                j += 1
            if _quote_continuation_aborts(
                text, n, line_start, j, saw_tab, key_indent, allow_entry_continuation
            ):
                return None, line_start
            continue
        j += 1
    return None, n


def _line_starts_new_entry(text: str, start: int, end: int) -> bool:
    """Return True if ``text[start:end]`` begins a new mapping key, sequence item, or doc marker."""
    if start >= end:
        return False
    first = text[start]
    if first in ("-", "?") and (start + 1 == end or text[start + 1] in (" ", "\t")):
        return True
    if text[start : start + 3] in ("---", "...") and (start + 3 == end or text[start + 3] in (" ", "\t")):
        return True
    prev_ch = ""
    for k in range(start, end):
        c = text[k]
        if c == "#" and (k == start or prev_ch in (" ", "\t")):
            return False
        if c == ":" and (k + 1 == end or text[k + 1] in (" ", "\t")):
            return True
        prev_ch = c
    return False


def _normalize_yaml_workflow_stdlib(text: str) -> tuple[str, list[int]]:
    """Desync-immune, zero-dependency YAML normalizer with exact 1-based git LF line mapping.

    Security invariants:
    - Zero file-wide sticky ``in_quote`` state and zero ``flow_depth`` counter.
    - Stateless YAML escape and ``\\``-continuation decoding run unconditionally
      on every non-comment span (including block spans) so a malformed,
      plain-scalar, or false block-scalar entry can never blind later lines.
    - Indentation-only block-scalar mode only preserves literal ``#`` inside block bodies.
    - Line-local scalar-start tracking + indentation-bounded, ``O(N)``-memoized
      closed-quote lookahead preserves ``#`` inside valid single/multiline quotes.
    """
    text = text.removeprefix("\ufeff")
    out_chars: list[str] = []
    out_lines: list[int] = []
    n = len(text)
    i = 0
    lf_line = 1

    in_block = False
    block_parent_indent = -1
    block_content_indent: int | None = None
    pending_parent_indent: int | None = None
    prev_line_ended_flow_sep = False
    last_key_indent = -1
    after_bs_cont = False
    no_close_until: dict[str, int] = {'"': -1, "'": -1}

    def _emit_decoded(start: int, end: int, cur_lf: int, *, decode_dq: bool, decode_sq: bool) -> int:
        if start >= end:
            return cur_lf
        chunk, chunk_lines, next_lf = _decode_yaml_escapes_stateless(
            text, start, end, cur_lf, decode_dq=decode_dq, decode_sq=decode_sq
        )
        if chunk:
            out_chars.append(chunk)
            out_lines.extend(chunk_lines)
        return next_lf

    while i < n:
        if in_block:
            j = i
            while j < n and text[j] == " ":
                j += 1
            indent = j - i
            if j == n or text[j] in _YAML_LINE_BREAKS:
                if indent:
                    out_chars.append(text[i:j])
                    out_lines.extend([lf_line] * indent)
                if j < n:
                    out_chars.append("\n")
                    out_lines.append(lf_line)
                    i, lf_line = _advance_yaml_linebreak(text, j, lf_line)
                else:
                    i = n
                continue
            exited = False
            if block_content_indent is None:
                if indent <= block_parent_indent:
                    exited = True
                else:
                    block_content_indent = indent
            elif indent < block_content_indent:
                exited = True
            if exited:
                in_block = False
                block_parent_indent = -1
                block_content_indent = None
                pending_parent_indent = None
                prev_line_ended_flow_sep = False
                continue
            cur_start = i
            k = j
            while True:
                while k < n and text[k] not in _YAML_LINE_BREAKS:
                    k += 1
                if cur_start < k < n and text[k - 1] == "\\":
                    bs_count = 0
                    bs_idx = k - 1
                    while bs_idx >= cur_start and text[bs_idx] == "\\":
                        bs_count += 1
                        bs_idx -= 1
                    if bs_count % 2 == 1:
                        next_i, next_lf = _advance_yaml_linebreak(text, k, lf_line)
                        sp = next_i
                        while sp < n and text[sp] == " ":
                            sp += 1
                        next_indent = sp - next_i
                        ws_end = sp
                        while ws_end < n and text[ws_end] in (" ", "\t"):
                            ws_end += 1
                        if ws_end < n and text[ws_end] not in _YAML_LINE_BREAKS and text[ws_end] != "#":
                            lf_line = _emit_decoded(
                                cur_start, k - 1, lf_line, decode_dq=True, decode_sq=True
                            )
                            if next_indent < block_content_indent:
                                in_block = False
                                block_parent_indent = -1
                                block_content_indent = None
                                pending_parent_indent = None
                                prev_line_ended_flow_sep = False
                                i, lf_line = next_i, next_lf
                                after_bs_cont = True
                                break
                            cur_start = ws_end
                            k = ws_end
                            lf_line = next_lf
                            continue
                lf_line = _emit_decoded(cur_start, k, lf_line, decode_dq=True, decode_sq=True)
                if k < n:
                    out_chars.append("\n")
                    out_lines.append(lf_line)
                    i, lf_line = _advance_yaml_linebreak(text, k, lf_line)
                else:
                    i = n
                break
            continue

        is_bs_cont = after_bs_cont
        after_bs_cont = False

        line_end = i
        while line_end < n and text[line_end] not in _YAML_LINE_BREAKS:
            line_end += 1

        p = i
        while p < line_end and text[p] == " ":
            p += 1
        line_indent = p - i
        if is_bs_cont:
            while p < line_end and text[p] in (" ", "\t"):
                p += 1

        if p == line_end:
            if line_indent and not is_bs_cont:
                out_chars.append(text[i:p])
                out_lines.extend([lf_line] * line_indent)
            if line_end < n:
                out_chars.append("\n")
                out_lines.append(lf_line)
                i, lf_line = _advance_yaml_linebreak(text, line_end, lf_line)
            else:
                i = n
            continue

        if text[p] == "#":
            if line_end < n:
                out_chars.append("\n")
                out_lines.append(lf_line)
                i, lf_line = _advance_yaml_linebreak(text, line_end, lf_line)
            else:
                i = n
            continue

        if not is_bs_cont and out_chars and line_indent <= last_key_indent and _line_starts_new_entry(text, p, line_end):
            out_chars.append("\x01")
            out_lines.append(lf_line)

        if line_indent and not is_bs_cont:
            out_chars.append(text[i:p])
            out_lines.extend([lf_line] * line_indent)

        line_start = i
        cur = p
        seg_start = p
        at_scalar_start = True
        saw_flow_opener = False
        prev_was_json_like = False
        entry_indent = line_indent
        seq_dash_indent: int | None = None
        first_after_dash_col: int | None = None
        after_seq_dash = False
        line_has_token = False
        line_seen_map_colon = False
        line_ended_with_container = False
        line_ended_with_flow_sep = False
        prev_ch = " " if line_indent > 0 else "\n"
        entered_block = False

        if (
            not is_bs_cont
            and line_indent == 0
            and text[cur : cur + 3] in ("---", "...")
            and (cur + 3 == line_end or text[cur + 3] in (" ", "\t"))
        ):
            pending_parent_indent = None
            prev_line_ended_flow_sep = False
            last_key_indent = -1
            if out_chars:
                out_chars.append("\x01")
                out_lines.append(lf_line)
            cur += 3
            prev_ch = text[cur - 1]
            at_scalar_start = True

        while cur < line_end:
            ch = text[cur]
            if ch == "#" and (cur == p or prev_ch in (" ", "\t")):
                lf_line = _emit_decoded(seg_start, cur, lf_line, decode_dq=True, decode_sq=True)
                seg_start = line_end
                break
            if ch in ("&", "!") and at_scalar_start:
                if after_seq_dash:
                    if first_after_dash_col is None:
                        first_after_dash_col = cur - line_start
                    after_seq_dash = False
                k = cur + 1
                while k < line_end and text[k] not in _YAML_NODE_PROP_STOPS:
                    k += 1
                prev_ch = text[k - 1]
                cur = k
                prev_was_json_like = False
                continue
            if (
                ch in ("|", ">")
                and at_scalar_start
                and not saw_flow_opener
                and (
                    line_seen_map_colon
                    or seq_dash_indent is not None
                    or line_ended_with_container
                    or (
                        not line_has_token
                        and pending_parent_indent is not None
                        and line_indent > pending_parent_indent
                    )
                    or (not out_chars and line_indent == 0)
                )
            ):
                hdr = _parse_yaml_block_header(text, cur)
                if hdr is not None:
                    explicit_indent, emit_end, hdr_line_end = hdr
                    lf_line = _emit_decoded(seg_start, emit_end, lf_line, decode_dq=True, decode_sq=True)
                    if not line_has_token and pending_parent_indent is not None and line_indent > pending_parent_indent:
                        block_parent_indent = pending_parent_indent
                    elif seq_dash_indent is not None and not line_seen_map_colon:
                        block_parent_indent = seq_dash_indent
                    else:
                        block_parent_indent = entry_indent
                    block_content_indent = (
                        block_parent_indent + explicit_indent if explicit_indent is not None else None
                    )
                    pending_parent_indent = None
                    prev_line_ended_flow_sep = False
                    if hdr_line_end < n:
                        out_chars.append("\n")
                        out_lines.append(lf_line)
                        i, lf_line = _advance_yaml_linebreak(text, hdr_line_end, lf_line)
                        in_block = True
                    else:
                        i = n
                    entered_block = True
                    break
            if ch in ('"', "'") and at_scalar_start:
                if after_seq_dash:
                    if first_after_dash_col is None:
                        first_after_dash_col = cur - line_start
                    after_seq_dash = False
                is_pending_next_line = (
                    not line_has_token
                    and pending_parent_indent is not None
                    and line_indent > pending_parent_indent
                )
                if is_pending_next_line:
                    q_parent_indent = pending_parent_indent
                elif seq_dash_indent is not None and not line_seen_map_colon:
                    q_parent_indent = seq_dash_indent
                else:
                    q_parent_indent = entry_indent
                allow_entry_cont = (
                    saw_flow_opener
                    or line_seen_map_colon
                    or seq_dash_indent is not None
                    or is_pending_next_line
                    or (not line_has_token and prev_line_ended_flow_sep)
                )
                close_pos: int | None = None
                if cur >= no_close_until[ch]:
                    close_pos, scanned_to = _find_bounded_quote_close(
                        text,
                        cur,
                        q_parent_indent,
                        allow_entry_continuation=allow_entry_cont,
                    )
                    if close_pos is None and scanned_to > no_close_until[ch]:
                        no_close_until[ch] = scanned_to
                if close_pos is not None:
                    lf_line = _emit_decoded(seg_start, cur, lf_line, decode_dq=True, decode_sq=True)
                    lf_line = _emit_decoded(
                        cur,
                        close_pos + 1,
                        lf_line,
                        decode_dq=(ch == '"'),
                        decode_sq=(ch == "'"),
                    )
                    cur = close_pos + 1
                    if cur > line_end:
                        line_end = cur
                        while line_end < n and text[line_end] not in _YAML_LINE_BREAKS:
                            line_end += 1
                    seg_start = cur
                    at_scalar_start = False
                    prev_was_json_like = True
                    prev_ch = ch
                    line_has_token = True
                    line_ended_with_container = False
                    line_ended_with_flow_sep = False
                    continue
                at_scalar_start = False
                prev_was_json_like = False
                line_has_token = True
                line_ended_with_container = False
                line_ended_with_flow_sep = False
                prev_ch = ch
                cur += 1
                continue
            if ch in (" ", "\t"):
                prev_ch = ch
                cur += 1
                continue
            next_is_sep = cur + 1 == line_end or text[cur + 1] in (" ", "\t")
            if ch in ("[", "{") and (at_scalar_start or saw_flow_opener):
                saw_flow_opener = True
                at_scalar_start = True
                after_seq_dash = False
                line_has_token = True
                line_ended_with_container = False
                line_ended_with_flow_sep = True
                prev_was_json_like = False
            elif ch in ("]", "}") and saw_flow_opener:
                at_scalar_start = False
                prev_was_json_like = True
                line_has_token = True
                line_ended_with_container = False
                line_ended_with_flow_sep = False
            elif ch == "," and (saw_flow_opener or prev_was_json_like):
                saw_flow_opener = True
                at_scalar_start = True
                prev_was_json_like = False
                line_has_token = True
                line_ended_with_container = False
                line_ended_with_flow_sep = True
            elif ch == "-" and not saw_flow_opener and (not line_has_token or after_seq_dash) and next_is_sep:
                col = cur - line_start
                seq_dash_indent = col
                entry_indent = col
                first_after_dash_col = None
                after_seq_dash = True
                line_has_token = True
                line_ended_with_container = True
                line_ended_with_flow_sep = False
                at_scalar_start = True
                prev_was_json_like = False
            elif ch == "?" and not saw_flow_opener and (not line_has_token or after_seq_dash) and next_is_sep:
                if after_seq_dash:
                    first_after_dash_col = cur - line_start
                    after_seq_dash = False
                line_has_token = True
                line_ended_with_container = True
                line_ended_with_flow_sep = False
                at_scalar_start = True
                prev_was_json_like = False
            elif ch == ":" and (
                next_is_sep
                or prev_was_json_like
                or (saw_flow_opener and cur + 1 < line_end and text[cur + 1] in ",[]{}")
            ):
                if not saw_flow_opener:
                    if first_after_dash_col is not None:
                        entry_indent = first_after_dash_col
                    line_seen_map_colon = True
                    line_ended_with_container = True
                    last_key_indent = entry_indent
                after_seq_dash = False
                line_has_token = True
                line_ended_with_flow_sep = False
                at_scalar_start = True
                prev_was_json_like = False
            else:
                if after_seq_dash:
                    first_after_dash_col = cur - line_start
                    after_seq_dash = False
                line_has_token = True
                line_ended_with_container = False
                line_ended_with_flow_sep = False
                at_scalar_start = False
                prev_was_json_like = False
            prev_ch = ch
            cur += 1

        if entered_block:
            continue

        if seg_start < line_end < n and text[line_end - 1] == "\\":
            bs_count = 0
            bs_idx = line_end - 1
            while bs_idx >= seg_start and text[bs_idx] == "\\":
                bs_count += 1
                bs_idx -= 1
            if bs_count % 2 == 1:
                next_i, next_lf = _advance_yaml_linebreak(text, line_end, lf_line)
                ws_end = next_i
                while ws_end < n and text[ws_end] in (" ", "\t"):
                    ws_end += 1
                if ws_end < n and text[ws_end] not in _YAML_LINE_BREAKS and text[ws_end] != "#":
                    lf_line = _emit_decoded(seg_start, line_end - 1, lf_line, decode_dq=True, decode_sq=True)
                    pending_parent_indent = None
                    prev_line_ended_flow_sep = False
                    i, lf_line = next_i, next_lf
                    after_bs_cont = True
                    continue

        if seg_start < line_end:
            lf_line = _emit_decoded(seg_start, line_end, lf_line, decode_dq=True, decode_sq=True)
        if line_ended_with_container:
            pending_parent_indent = entry_indent
        elif line_has_token:
            pending_parent_indent = None
        if line_has_token:
            prev_line_ended_flow_sep = line_ended_with_flow_sep
        if line_end < n:
            out_chars.append("\n")
            out_lines.append(lf_line)
            i, lf_line = _advance_yaml_linebreak(text, line_end, lf_line)
        else:
            i = n

    return "".join(out_chars), out_lines


def _normalize_yaml_workflow_csafeloader(text: str) -> tuple[str, list[int]] | None:
    """Primary Layer 1 YAML normalizer using optional LibYAML ``CSafeLoader`` ``yaml.scan()``.

    Uses ``ScalarToken`` marks (which start strictly at the scalar token itself,
    never at preceding ``&anchor``/``!!tag`` properties or intervening comments).
    Returns ``None`` if ``CSafeLoader`` is unavailable or scanning fails/exceeds
    the token budget so ``_normalize_yaml_workflow`` falls back cleanly to the
    desync-immune stdlib normalizer.
    """
    yaml_pair = _get_yaml_csafeloader()
    if yaml_pair is None:
        return None
    yaml_mod, csafe_loader = yaml_pair

    # Strip leading UTF-8 BOM before offset table construction and yaml.scan()
    # to prevent CSafeLoader's off-by-1 mark.index shift on BOM-prefixed inputs.
    work_text = text.removeprefix("\ufeff")
    s1 = _YAML_FORBIDDEN_CTRL_RE.sub(" ", work_text)

    def _scan_scalar_tokens(src: str) -> list[Any] | None:
        scalars: list[Any] = []
        tok_count = 0
        try:
            for tok in yaml_mod.scan(src, Loader=csafe_loader):
                tok_count += 1
                if tok_count > _YAML_MAX_PARSE_EVENTS:
                    return None
                if isinstance(tok, yaml_mod.ScalarToken):
                    scalars.append(tok)
        except (yaml_mod.YAMLError, RecursionError):
            return None
        return scalars

    tokens = _scan_scalar_tokens(s1)
    if tokens is not None:
        work_text = s1
    elif _YAML_V12_NON_LF_RE.search(s1):
        s2 = _YAML_V12_NON_LF_RE.sub(" ", s1)
        tokens = _scan_scalar_tokens(s2)
        if tokens is None:
            return None
        work_text = s2
    else:
        return None

    lf_offsets = [idx for idx, ch in enumerate(work_text) if ch == "\n"]

    def _lf_line_at(idx: int) -> int:
        return bisect.bisect_left(lf_offsets, idx) + 1

    out_chars: list[str] = []
    out_lines: list[int] = []
    work_len = len(work_text)

    for tok in tokens:
        val = tok.value
        if not val:
            continue
        si = tok.start_mark.index
        ei = tok.end_mark.index
        if si < 0 or ei < si or ei > work_len:
            return None
        trim_ei = ei
        while trim_ei > si and work_text[trim_ei - 1] in (" ", "\t", "\n", "\r", "\x85", "\u2028", "\u2029"):
            trim_ei -= 1
        start_lf = _lf_line_at(si)
        end_lf = _lf_line_at(trim_ei - 1) if trim_ei > si else start_lf

        if out_chars:
            out_chars.append(_YAML_TOKEN_SEP)
            out_lines.extend([start_lf, start_lf, start_lf])

        style = tok.style or ""
        if start_lf == end_lf:
            out_chars.append(val)
            out_lines.extend([start_lf] * len(val))
        elif style in ("|", ">"):
            hdr_pos = si
            while hdr_pos < trim_ei and work_text[hdr_pos] not in _YAML_LINE_BREAKS:
                hdr_pos += 1
            if hdr_pos < trim_ei:
                body_start, body_lf = _advance_yaml_linebreak(work_text, hdr_pos, start_lf, trim_ei)
            else:
                body_start, body_lf = trim_ei, start_lf
            chunk, chunk_lines, _ = _decode_yaml_escapes_stateless(
                work_text, body_start, trim_ei, body_lf, decode_dq=False, decode_sq=False
            )
            if chunk:
                out_chars.append(chunk)
                out_lines.extend(chunk_lines)
        else:
            chunk, chunk_lines, _ = _decode_yaml_escapes_stateless(
                work_text,
                si,
                trim_ei,
                start_lf,
                decode_dq=(style == '"'),
                decode_sq=(style == "'"),
            )
            if chunk:
                out_chars.append(chunk)
                out_lines.extend(chunk_lines)

    return "".join(out_chars), out_lines


def _normalize_yaml_workflow(text: str) -> tuple[str, list[int]]:
    """Normalize a GitHub Actions YAML workflow with exact 1-based git LF line mapping.

    Uses optional LibYAML ``CSafeLoader`` ``yaml.scan()`` as Layer 1 and falls
    back cleanly to the desync-immune pure-stdlib normalizer (Layer 2) whenever
    PyYAML/``CSafeLoader`` is absent or raises ``YAMLError`` / ``RecursionError``.
    """
    csafe_result = _normalize_yaml_workflow_csafeloader(text)
    if csafe_result is not None:
        return csafe_result
    return _normalize_yaml_workflow_stdlib(text)


def _scan_workflow(rel_path: str, text: str, allowed_lines: set[int] | None) -> list[Finding]:
    findings: list[Finding] = []
    text = text.removeprefix("\ufeff")
    lines = _split_lf_lines(text)
    norm_text, norm_lines = _normalize_yaml_workflow(text)

    file_has_prt = False
    file_has_pr_head = False
    diff_touched_prt = False
    diff_touched_pr_head = False
    first_prt_line: int | None = None
    first_pr_head_line: int | None = None
    touched_prt_line: int | None = None
    touched_pr_head_line: int | None = None
    emitted_ci001_lines: set[int] = set()

    for m in _GHA_PRT_RE.finditer(norm_text):
        raw_lines = [norm_lines[k] for k in range(m.start(), m.end())]
        if not raw_lines:
            continue
        span_lines = set(range(min(raw_lines), max(raw_lines) + 1))
        file_has_prt = True
        if first_prt_line is None:
            first_prt_line = min(span_lines)
        touched = sorted(span_lines) if allowed_lines is None else sorted(ln for ln in span_lines if ln in allowed_lines)
        if touched:
            diff_touched_prt = True
            hit_line = touched[0]
            if touched_prt_line is None:
                touched_prt_line = hit_line
            if hit_line not in emitted_ci001_lines:
                emitted_ci001_lines.add(hit_line)
                raw_ev = lines[hit_line - 1].strip() if 0 < hit_line <= len(lines) else "pull_request_target"
                findings.append(
                    Finding(
                        rule_id="OCG-CI-001",
                        severity="high",
                        category="ci-cd",
                        file=rel_path,
                        line=hit_line,
                        title="Workflow uses privileged `pull_request_target` trigger",
                        evidence=raw_ev[:140],
                        remediation="Use `pull_request` unless strictly necessary, and never checkout untrusted PR head code under `pull_request_target`.",
                        cwe="CWE-269",
                    )
                )

    for m in _GHA_PR_HEAD_RE.finditer(norm_text):
        raw_lines = [norm_lines[k] for k in range(m.start(), m.end())]
        if not raw_lines:
            continue
        span_lines = set(range(min(raw_lines), max(raw_lines) + 1))
        file_has_pr_head = True
        if first_pr_head_line is None:
            first_pr_head_line = min(span_lines)
        touched = sorted(span_lines) if allowed_lines is None else sorted(ln for ln in span_lines if ln in allowed_lines)
        if touched:
            diff_touched_pr_head = True
            if touched_pr_head_line is None:
                touched_pr_head_line = touched[0]

    for idx, line in enumerate(lines, start=1):
        if allowed_lines is not None and idx not in allowed_lines:
            continue
        for sub_line in _YAML_NON_LF_BREAK_RE.split(line):
            stripped = sub_line.strip()
            if stripped.startswith("#"):
                continue

            if re.search(r"\bpermissions:\s*write-all\b", sub_line):
                findings.append(
                    Finding(
                        rule_id="OCG-CI-002",
                        severity="high",
                        category="ci-cd",
                        file=rel_path,
                        line=idx,
                        title="Overly broad `permissions: write-all` in GitHub Actions",
                        evidence=stripped[:140],
                        remediation="Scope workflow permissions to least privilege (e.g., `contents: read`).",
                        cwe="CWE-250",
                    )
                )
            if GHA_UNTRUSTED_EXPR.search(sub_line):
                findings.append(
                    Finding(
                        rule_id="OCG-CI-003",
                        severity="critical",
                        category="ci-cd",
                        file=rel_path,
                        line=idx,
                        title="Untrusted GitHub event expression interpolated in workflow",
                        evidence=stripped[:140],
                        remediation="Pass untrusted event fields through an intermediate `env:` variable instead of `${{ ... }}` inside `run:`.",
                        cwe="CWE-78",
                    )
                )
            m = GHA_USES_RE.match(sub_line)
            if m:
                action_ref, tag = m.group(1), m.group(2)
                if not action_ref.startswith("./") and not SHA40_RE.match(tag) and not action_ref.startswith("actions/"):
                    findings.append(
                        Finding(
                            rule_id="OCG-CI-004",
                            severity="medium",
                            category="supply-chain",
                            file=rel_path,
                            line=idx,
                            title=f"Third-party GitHub Action `{action_ref}@{tag}` not pinned to a full commit SHA",
                            evidence=stripped[:140],
                            remediation="Pin third-party actions to an immutable 40-character commit SHA.",
                            cwe="CWE-829",
                        )
                    )
    if file_has_prt and file_has_pr_head and (allowed_lines is None or diff_touched_prt or diff_touched_pr_head):
        ci005_line = (
            touched_pr_head_line
            if touched_pr_head_line is not None
            else (touched_prt_line if touched_prt_line is not None else (first_pr_head_line or first_prt_line or 1))
        )
        findings.append(
            Finding(
                rule_id="OCG-CI-005",
                severity="critical",
                category="ci-cd",
                file=rel_path,
                line=ci005_line,
                title="`pull_request_target` combined with PR head ref checkout (pwn-request)",
                evidence="pull_request_target + github.event.pull_request.head",
                remediation="Never check out and execute untrusted fork code in a `pull_request_target` workflow.",
                cwe="CWE-269",
            )
        )
    return findings


def _scan_package_json(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    text = text.removeprefix("\ufeff")
    try:
        data = json.loads(text, parse_int=lambda _s: 0)
    except (ValueError, RecursionError):
        return findings
    if not isinstance(data, dict):
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    lifecycle_hooks = ("preinstall", "install", "postinstall", "prepare")
    for k, v in scripts.items():
        if not isinstance(k, str) or k not in lifecycle_hooks or not isinstance(v, str):
            continue
        if re.search(r"\b(?:curl|wget|bash|sh\s+-c|powershell|nc|base64|eval|node\s+-e)\b", v, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="OCG-SUPPLY-001",
                    severity="critical",
                    category="supply-chain",
                    file=rel_path,
                    line=1,
                    title=f"Suspicious npm `{k}` lifecycle hook executes shell/network commands",
                    evidence=f'"{k}": "{v[:120]}"',
                    remediation="Remove network or shell execution from install lifecycle hooks.",
                    cwe="CWE-829",
                )
            )
    return findings


def scan_file(rel_path: str, text: str, allowed_lines: set[int] | None = None) -> list[Finding]:
    """Run all deterministic OpenCopilot Guard rules against a single file."""
    findings: list[Finding] = []
    text = text.removeprefix("\ufeff")
    lines = _split_lf_lines(text)

    for idx, line in enumerate(lines, start=1):
        if allowed_lines is not None and idx not in allowed_lines:
            continue

        if any(ch in BIDI_CHARS for ch in line):
            findings.append(
                Finding(
                    rule_id="OCG-EXEC-004",
                    severity="critical",
                    category="obfuscation",
                    file=rel_path,
                    line=idx,
                    title="Trojan Source bidirectional Unicode control character detected",
                    evidence=repr(line[:120]),
                    remediation="Remove invisible Unicode bidi control characters from source files.",
                    cwe="CWE-116",
                )
            )

        for rule_id, sev, pat, title, rem in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        category="secrets",
                        file=rel_path,
                        line=idx,
                        title=title,
                        evidence="[redacted matching secret pattern]",
                        remediation=rem,
                        cwe="CWE-798",
                    )
                )

        for rule_id, sev, cat, pat, title, rem, cwe in CODE_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=sev,
                        category=cat,
                        file=rel_path,
                        line=idx,
                        title=title,
                        evidence=line.strip()[:140],
                        remediation=rem,
                        cwe=cwe,
                    )
                )

    norm = rel_path.replace("\\", "/")
    if norm.endswith(".py"):
        findings.extend(_scan_python_ast(rel_path, text, allowed_lines))
    if ".github/workflows/" in norm and norm.endswith((".yml", ".yaml")):
        findings.extend(_scan_workflow(rel_path, text, allowed_lines))
    if norm.endswith("package.json"):
        findings.extend(_scan_package_json(rel_path, text))

    return findings


_GIT_DIFF_RANGE_RE = re.compile(
    r"^[A-Za-z0-9_./~^@][A-Za-z0-9_./~^@-]*(?:\.\.\.?[A-Za-z0-9_./~^@][A-Za-z0-9_./~^@-]*)?$"
)


def _validate_diff_range(diff_range: str) -> str:
    """Validate a git diff ref/range to prevent git CLI option injection."""
    if not isinstance(diff_range, str) or not diff_range:
        raise ValueError("diff_range must be a non-empty git ref or range")
    if diff_range.startswith("-"):
        raise ValueError(f"Invalid git diff_range (leading '-' not allowed): {diff_range!r}")
    if not _GIT_DIFF_RANGE_RE.match(diff_range):
        raise ValueError(f"Invalid git diff_range: {diff_range!r}")
    return diff_range


_GIT_C_ESCAPES: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
    '"': ord('"'),
    "\\": ord("\\"),
}


def _unquote_git_path(quoted: str) -> str:
    """Decode a git C-quoted path body (without surrounding double quotes)."""
    out = bytearray()
    i = 0
    n = len(quoted)
    while i < n:
        ch = quoted[i]
        if ch == "\\" and i + 1 < n:
            nxt = quoted[i + 1]
            if nxt in _GIT_C_ESCAPES:
                out.append(_GIT_C_ESCAPES[nxt])
                i += 2
                continue
            if i + 3 < n and all(c in "01234567" for c in quoted[i + 1 : i + 4]):
                val = int(quoted[i + 1 : i + 4], 8)
                if val <= 255:
                    out.append(val)
                else:
                    out.extend(quoted[i : i + 4].encode("utf-8", errors="surrogateescape"))
                i += 4
                continue
            out.extend(nxt.encode("utf-8", errors="surrogateescape"))
            i += 2
            continue
        out.extend(ch.encode("utf-8", errors="surrogateescape"))
        i += 1
    return out.decode("utf-8", errors="surrogateescape")


def _parse_diff_target_path(raw: str) -> str | None:
    """Parse a unified diff ``+++ `` header line into a repo-relative target path."""
    if not raw.startswith("+++ "):
        return None
    body = raw[4:]
    if body == "/dev/null" or body.startswith("/dev/null\t"):
        return None
    if body.startswith('"'):
        stripped = body.rstrip("\t")
        if len(stripped) >= 2 and stripped.endswith('"'):
            unquoted = _unquote_git_path(stripped[1:-1])
            if unquoted.startswith("b/"):
                return unquoted[2:]
        return None
    if body.startswith("b/"):
        return body[2:].rstrip("\t")
    return None


def _parse_unified_diff_added_lines(diff_text: str) -> tuple[dict[str, set[int]], bool]:
    """Parse unified git diff output into ({rel_path: {added_line_numbers}}, saw_binary)."""
    added: dict[str, set[int]] = {}
    cur_file: str | None = None
    cur_line = 0
    in_hunk = False
    saw_binary = False
    raw_lines = diff_text.split("\n")
    if diff_text.endswith("\n"):
        raw_lines.pop()
    for raw in raw_lines:
        hdr = raw.removesuffix("\r")
        if hdr.startswith("diff --git "):
            cur_file = None
            in_hunk = False
        elif not in_hunk and (hdr.startswith("Binary files ") or hdr == "GIT binary patch"):
            saw_binary = True
        elif not in_hunk and hdr.startswith("+++ "):
            cur_file = _parse_diff_target_path(hdr)
            if cur_file is not None:
                added.setdefault(cur_file, set())
        elif hdr.startswith("@@ "):
            m = re.search(r"\+(\d+)(?:,(\d+))?", hdr)
            if m:
                cur_line = int(m.group(1))
                in_hunk = True
        elif in_hunk and cur_file and raw.startswith("+"):
            added[cur_file].add(cur_line)
            cur_line += 1
        elif in_hunk and cur_file and raw.startswith(" "):
            cur_line += 1
    return added, saw_binary


def _git_diff_added_lines(repo_root: Path, diff_range: str) -> dict[str, set[int]]:
    """Return {rel_path: {added_line_numbers}} for a git diff range."""
    safe_range = _validate_diff_range(diff_range)
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "diff.interHunkContext=0",
            "-c",
            "diff.relative=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "-U0",
            safe_range,
            "--",
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff failed ({proc.returncode}): {err}")

    added, saw_binary = _parse_unified_diff_added_lines(
        proc.stdout.decode("utf-8", errors="surrogateescape")
    )

    if saw_binary:
        names_proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "-c",
                "core.quotePath=false",
                "-c",
                "diff.relative=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--name-only",
                "-z",
                "--diff-filter=ACMRT",
                safe_range,
                "--",
            ],
            capture_output=True,
            check=False,
        )
        if names_proc.returncode != 0:
            err = names_proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git diff --name-only failed ({names_proc.returncode}): {err}")

        resolved_root = repo_root.resolve()
        masked_text_paths: list[str] = []
        for raw_path in names_proc.stdout.split(b"\x00"):
            if not raw_path:
                continue
            rel = raw_path.decode("utf-8", errors="surrogateescape")
            if rel in added:
                continue
            resolved_cand = _resolve_contained_regular_file(resolved_root, repo_root / rel)
            if resolved_cand is None:
                continue
            if _is_text_file(resolved_cand):
                masked_text_paths.append(rel)

        batch_size = 200
        for i in range(0, len(masked_text_paths), batch_size):
            batch = masked_text_paths[i : i + batch_size]
            text_proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_root),
                    "--literal-pathspecs",
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.noprefix=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "-c",
                    "diff.interHunkContext=0",
                    "-c",
                    "diff.relative=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-color",
                    "--text",
                    "-U0",
                    safe_range,
                    "--",
                    *batch,
                ],
                capture_output=True,
                check=False,
            )
            if text_proc.returncode != 0:
                err = text_proc.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(
                    f"git diff --text failed ({text_proc.returncode}): {err}"
                )
            extra_added, _ = _parse_unified_diff_added_lines(
                text_proc.stdout.decode("utf-8", errors="surrogateescape")
            )
            for path_key, line_nums in extra_added.items():
                added.setdefault(path_key, set()).update(line_nums)

    return added


def _resolve_contained_regular_file(resolved_root: Path, candidate: Path) -> Path | None:
    """Resolve ``candidate`` as a regular file contained in ``resolved_root``, refusing symlinks."""
    try:
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve()
        if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
            return None
        return resolved
    except (OSError, RuntimeError):
        return None


def _resolve_git_toplevel(directory: Path) -> Path:
    proc = subprocess.run(
        ["git", "-C", str(directory), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        top = proc.stdout.strip()
        if top:
            return Path(top).resolve()
    return directory


def scan_repository(
    root: str | Path,
    *,
    diff_range: str | None = None,
    llm_url: str | None = None,
    llm_model: str | None = None,
    llm_api_key: str | None = None,
) -> dict:
    """Scan a repository (or git diff range) and return a structured report."""
    repo_root = Path(root).resolve()
    findings: list[Finding] = []
    scanned_files = 0

    if not repo_root.exists():
        raise FileNotFoundError(f"Scan path does not exist: {repo_root}")

    if diff_range:
        if repo_root.is_file():
            diff_root = _resolve_git_toplevel(repo_root.parent)
            resolved_diff_root = diff_root.resolve()
            diff_map = _git_diff_added_lines(diff_root, diff_range)
            single_targets: list[tuple[Path, str, set[int] | None]] = []
            for rel, lines in diff_map.items():
                if not lines:
                    continue
                cand = _resolve_contained_regular_file(resolved_diff_root, diff_root / rel)
                if cand is not None and cand == repo_root:
                    rel_out = (
                        f".github/workflows/{repo_root.name}"
                        if "/.github/workflows/" in repo_root.as_posix()
                        and ".github/workflows/" not in rel.replace("\\", "/")
                        else rel
                    )
                    single_targets.append((cand, rel_out, lines))
            targets = single_targets
        else:
            diff_root = _resolve_git_toplevel(repo_root)
            resolved_diff_root = diff_root.resolve()
            diff_map = _git_diff_added_lines(diff_root, diff_range)
            dir_targets: list[tuple[Path, str, set[int] | None]] = []
            for rel, lines in diff_map.items():
                if not lines:
                    continue
                cand = _resolve_contained_regular_file(resolved_diff_root, diff_root / rel)
                if cand is None or not cand.is_relative_to(repo_root):
                    continue
                dir_targets.append((cand, rel, lines))
            targets = dir_targets
    elif repo_root.is_file():
        norm_posix = repo_root.as_posix()
        rel_single = (
            f".github/workflows/{repo_root.name}"
            if "/.github/workflows/" in norm_posix
            else repo_root.name
        )
        targets = [(repo_root, rel_single, None)]
    else:
        file_list: list[tuple[Path, str, set[int] | None]] = []
        for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
            dp = Path(dirpath)
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIRS and not (dp / d).is_symlink()
            ]
            for fn in filenames:
                fp = dp / fn
                resolved_fp = _resolve_contained_regular_file(repo_root, fp)
                if resolved_fp is None:
                    continue
                rel = str(fp.relative_to(repo_root)).replace("\\", "/")
                file_list.append((resolved_fp, rel, None))
        targets = file_list

    for fp, rel, allowed in targets:
        if not _is_text_file(fp):
            continue
        try:
            text = fp.read_bytes().decode("utf-8", errors="replace").removeprefix("\ufeff")
        except OSError:
            continue
        scanned_files += 1
        findings.extend(scan_file(rel, text, allowed_lines=allowed))

    # Optional local-LLM semantic review (zero mandatory cloud call)
    llm_summary = None
    if llm_url and findings:
        resolved_url = llm_url if str(llm_url).startswith(("http://", "https://")) else resolve_router_url(str(llm_url))
        resolved_url = _normalize_v1_base_url(resolved_url)
        api_key = resolve_auth_token(llm_api_key, base_url=resolved_url)
        effective_model = llm_model or resolve_default_model(base_url=resolved_url, api_key=api_key, timeout=1.5)
        llm_summary = _run_local_llm_triage(
            findings[:12],
            llm_url=resolved_url,
            model=effective_model,
            api_key=api_key,
        )

    counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "scanner": "opencopilot-guard",
        "root": str(repo_root),
        "diff_range": diff_range,
        "scanned_files": scanned_files,
        "finding_count": len(findings),
        "counts": counts,
        "findings": [f.to_dict() for f in findings],
        "llm_triage": llm_summary,
    }


def _run_local_llm_triage(
    findings: list[Finding],
    *,
    llm_url: str,
    model: str,
    api_key: str | None = None,
) -> str | None:
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 400,
        "messages": [
            {
                "role": "system",
                "content": "You are a concise AppSec reviewer. Summarize the highest-risk findings and exact fixes in 5 bullet points.",
            },
            {
                "role": "user",
                "content": json.dumps([f.to_dict() for f in findings]),
            },
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(
        f"{llm_url.rstrip('/')}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context_for_url(req.full_url)) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        RecursionError,
    ):
        return None


def exceeds_threshold(report: dict, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    min_rank = SEVERITY_RANK.get(fail_on, 3)
    return any(SEVERITY_RANK.get(f["severity"], 0) >= min_rank for f in report.get("findings", []))


def render_sarif(report: dict) -> dict:
    """Render findings as SARIF 2.1.0 for native GitHub Code Scanning upload."""
    sarif_level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules_seen: dict[str, dict] = {}
    results = []
    for f in report.get("findings", []):
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "properties": {"security-severity": "9.0" if f["severity"] == "critical" else "7.5" if f["severity"] == "high" else "5.0"},
            }
        results.append(
            {
                "ruleId": rid,
                "level": sarif_level.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']} — {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OpenCopilot Guard",
                        "informationUri": "https://opencopilot.dev/guard",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown(report: dict) -> str:
    counts = report["counts"]
    lines = [
        "### OpenCopilot Guard — Autonomous Security Scan",
        (
            f"Scanned **{report['scanned_files']}** files · **{report['finding_count']}** findings "
            f"(`{counts['critical']}` critical, `{counts['high']}` high, `{counts['medium']}` medium, `{counts['low']}` low)"
        ),
        "",
    ]
    if not report["findings"]:
        lines.append("All clear — zero security findings.")
    else:
        lines.append("| Severity | Rule | Location | Finding | Fix |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report["findings"][:50]:
            lines.append(
                f"| `{f['severity'].upper()}` | `{f['rule_id']}` | `{f['file']}:{f['line']}` | {f['title']} | {f['remediation']} |"
            )
    if report.get("llm_triage"):
        lines.extend(["", "#### Local LLM Semantic Triage", report["llm_triage"]])
    return "\n".join(lines)


def build_guard_parser(parser: argparse.ArgumentParser | None = None) -> argparse.ArgumentParser:
    p = parser or argparse.ArgumentParser(
        prog="opencopilot guard",
        description="Local-first autonomous PR, CI/CD, AST, secret, and supply-chain security scanner",
    )
    p.add_argument("path", nargs="?", default=".", help="Repository or directory to scan")
    p.add_argument("--diff", default=None, dest="diff_range", help="Optional git diff range (e.g. origin/main...HEAD)")
    p.add_argument("--format", default="text", choices=["text", "json", "markdown", "sarif"], dest="fmt")
    p.add_argument("--sarif", default=None, dest="sarif_path", help="Also write SARIF 2.1.0 output to this file")
    p.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "none"])
    p.add_argument("--llm-url", default=None, help="Optional OpenAI-compatible router URL for local semantic triage")
    p.add_argument("--llm-model", default=None, help="Model name for optional local semantic triage (defaults to ~/.aither/config.json or /v1/models)")
    return p


def render_text(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [
        (
            f"OpenCopilot Guard: scanned {report['scanned_files']} files — "
            f"{report['finding_count']} findings "
            f"(critical={c['critical']}, high={c['high']}, medium={c['medium']}, low={c['low']})"
        )
    ]
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['rule_id']} {f['file']}:{f['line']} — {f['title']}")
    return "\n".join(lines)


def run_guard(
    path: str | Path = ".",
    *,
    diff_range: str | None = None,
    fmt: str = "text",
    sarif_path: str | Path | None = None,
    fail_on: str = "high",
    llm_url: str | None = None,
    llm_model: str | None = None,
    llm_api_key: str | None = None,
) -> tuple[int, dict[str, Any], str]:
    resolved_llm_url = llm_url
    if resolved_llm_url and not str(resolved_llm_url).startswith(("http://", "https://")):
        resolved_llm_url = resolve_router_url(str(resolved_llm_url))
    if resolved_llm_url:
        resolved_llm_url = _normalize_v1_base_url(resolved_llm_url)
    api_key = resolve_auth_token(llm_api_key, base_url=resolved_llm_url) if resolved_llm_url else llm_api_key
    report = scan_repository(
        path,
        diff_range=diff_range,
        llm_url=resolved_llm_url,
        llm_model=llm_model,
        llm_api_key=api_key,
    )
    if sarif_path:
        with open(sarif_path, "w", encoding="utf-8") as fh:
            json.dump(render_sarif(report), fh, indent=2)
    if fmt == "json":
        rendered = json.dumps(report, indent=2)
    elif fmt == "sarif":
        rendered = json.dumps(render_sarif(report), indent=2)
    elif fmt == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)
    exit_code = 1 if exceeds_threshold(report, fail_on) else 0
    return exit_code, report, rendered


def main(argv: list[str] | None = None) -> int:
    args = build_guard_parser().parse_args(argv)
    try:
        exit_code, _report, rendered = run_guard(
            args.path,
            diff_range=args.diff_range,
            fmt=args.fmt,
            sarif_path=args.sarif_path,
            fail_on=args.fail_on,
            llm_url=args.llm_url,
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


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
