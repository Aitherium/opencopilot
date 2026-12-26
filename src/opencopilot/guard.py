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
_YAML_FLOW_INDICATORS = frozenset(",[]{}")
_YAML_EOL_RE = re.compile(r"[\n\r\x85\u2028\u2029]")
_YAML_DQ_STOP_RE = re.compile(r'["\\\n\r\x85\u2028\u2029]')
_YAML_SQ_STOP_RE = re.compile(r"['\n\r\x85\u2028\u2029]")
_YAML_FLOW_PLAIN_STOP_RE = re.compile(r"[,:\[\]{}#\n\r\x85\u2028\u2029]")
_YAML_BLOCK_PLAIN_STOP_RE = re.compile(r"[:#\n\r\x85\u2028\u2029]")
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


def _is_doc_marker_at(text: str, pos: int, n: int) -> bool:
    """Return True if ``text[pos:]`` begins with a YAML document marker (``---`` / ``...``)."""
    if pos + 3 > n:
        return False
    c0 = text[pos]
    if c0 != "-" and c0 != ".":
        return False
    marker = text[pos : pos + 3]
    if marker != "---" and marker != "...":
        return False
    return pos + 3 == n or text[pos + 3] in (" ", "\t") or text[pos + 3] in _YAML_LINE_BREAKS


def _is_valid_yaml_quote_closer(text: str, pos: int, n: int, flow_depth: int) -> bool:
    """Return True if a quote at ``pos`` is followed by a valid YAML 1.2 post-quote delimiter."""
    after = pos + 1
    if after == n:
        return True
    ch = text[after]
    if ch == "\n" or ch in _YAML_LINE_BREAKS:
        return True
    if flow_depth > 0:
        if ch in (",", "]", "}", ":"):
            return True
        if ch in (" ", "\t"):
            k = after + 1
            while k < n and text[k] in (" ", "\t"):
                k += 1
            return k == n or text[k] in _YAML_LINE_BREAKS or text[k] in ("#", ",", "]", "}", ":")
        return False
    if ch == ":":
        return after + 1 == n or text[after + 1] in (" ", "\t") or text[after + 1] in _YAML_LINE_BREAKS
    if ch in (" ", "\t"):
        k = after + 1
        while k < n and text[k] in (" ", "\t"):
            k += 1
        if k == n or text[k] in _YAML_LINE_BREAKS or text[k] == "#":
            return True
        if text[k] == ":":
            return k + 1 == n or text[k + 1] in (" ", "\t") or text[k + 1] in _YAML_LINE_BREAKS
        return False
    return False


def _scan_quoted_scalar_end(
    text: str,
    open_pos: int,
    n: int,
    flow_depth: int,
) -> tuple[int | None, int]:
    """Locate the matching closing quote of a YAML 1.2 quoted scalar starting at ``open_pos``.

    Stops unconditionally at column-0 ``---``/``...`` document markers or EOF,
    validates YAML 1.2 post-quote delimiters, and returns
    ``(close_pos_or_None, scanned_to)`` for strictly ``O(N)`` caller memoization.
    """
    q = text[open_pos]
    stop_search = _YAML_DQ_STOP_RE.search if q == '"' else _YAML_SQ_STOP_RE.search
    j = open_pos + 1
    while j < n:
        m = stop_search(text, j)
        if m is None:
            return None, n
        j = m.start()
        ch = text[j]
        if q == '"':
            if ch == "\\":
                if j + 1 >= n:
                    return None, n
                nxt = text[j + 1]
                if nxt == "\n":
                    j += 2
                    if j < n and (text[j] == "-" or text[j] == ".") and _is_doc_marker_at(text, j, n):
                        return None, j
                    continue
                if nxt in _YAML_LINE_BREAKS:
                    j, _ = _advance_yaml_linebreak(text, j + 1, 1)
                    if j < n and (text[j] == "-" or text[j] == ".") and _is_doc_marker_at(text, j, n):
                        return None, j
                    continue
                j += 2
                continue
            if ch == '"':
                if _is_valid_yaml_quote_closer(text, j, n, flow_depth):
                    return j, j + 1
                return None, j
        else:
            if ch == "'":
                if j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                if _is_valid_yaml_quote_closer(text, j, n, flow_depth):
                    return j, j + 1
                return None, j
        if ch == "\n":
            j += 1
        else:
            j, _ = _advance_yaml_linebreak(text, j, 1)
        if j < n and (text[j] == "-" or text[j] == ".") and _is_doc_marker_at(text, j, n):
            return None, j
    return None, n


def _line_has_uncommented_block_colon(text: str, start: int, line_end: int) -> bool:
    """Return True if ``text[start:line_end]`` contains an un-commented ``:`` + ws/EOL.

    Such a sequence is unconditionally illegal inside any YAML 1.2 plain scalar
    (YAML 1.2 [130] ``ns-plain-char``).
    """
    q = start
    while q < line_end:
        c = text[q]
        if c == "#" and (q == start or text[q - 1] in (" ", "\t")):
            return False
        if c == ":" and (q + 1 == line_end or text[q + 1] in (" ", "\t")):
            return True
        q += 1
    return False


def _is_yaml11_mapping_sibling_line(text: str, ws: int, line_end: int) -> bool:
    """Return True if ``text[ws:line_end]`` is a YAML 1.1 colon-bearing sibling mapping entry.

    Strictly single-line ``O(line_end - ws)`` inspection used only when ``BLOCK_PLAIN``
    follows a newline/sequence trailing-colon ``&anchor:`` and encounters a line at
    ``sp_indent == plain_parent_indent``. Every returning-True path requires an
    un-commented ``:`` followed by horizontal whitespace or EOL, which is provably
    illegal in any YAML 1.2 plain scalar.
    """
    p = ws
    while p < line_end and text[p] in ("&", "!"):
        if text[p] == "&":
            p += 1
            while p < line_end and text[p] not in (" ", "\t"):
                if text[p] == ":" and (p + 1 == line_end or text[p + 1] in (" ", "\t")):
                    return True
                p += 1
        else:
            if p + 1 < line_end and text[p + 1] == "<":
                p += 2
                while p < line_end and text[p] != ">":
                    p += 1
                if p < line_end and text[p] == ">":
                    p += 1
            else:
                p += 1
                while p < line_end and text[p] not in (" ", "\t"):
                    p += 1
        while p < line_end and text[p] in (" ", "\t"):
            p += 1
    if p >= line_end:
        return False

    nxt_ch = text[p]
    if nxt_ch == "#":
        return False
    if nxt_ch == '"' or nxt_ch == "'":
        q = p + 1
        if nxt_ch == '"':
            while q < line_end:
                c = text[q]
                if c == "\\":
                    q += 2
                    continue
                if c == '"':
                    q += 1
                    while q < line_end and text[q] in (" ", "\t"):
                        q += 1
                    return q < line_end and text[q] == ":" and (
                        q + 1 == line_end or text[q + 1] in (" ", "\t")
                    )
                q += 1
        else:
            while q < line_end:
                if text[q] == "'":
                    if q + 1 < line_end and text[q + 1] == "'":
                        q += 2
                        continue
                    q += 1
                    while q < line_end and text[q] in (" ", "\t"):
                        q += 1
                    return q < line_end and text[q] == ":" and (
                        q + 1 == line_end or text[q + 1] in (" ", "\t")
                    )
                q += 1
        return False
    if nxt_ch == "[" or nxt_ch == "{":
        depth = 0
        q = p
        while q < line_end:
            c = text[q]
            if (c == '"' or c == "'") and q > p and text[q - 1] in ("[", "{", ",", ":", "?", " ", "\t"):
                q += 1
                if c == '"':
                    while q < line_end:
                        qc = text[q]
                        if qc == "\\":
                            q += 2
                            continue
                        if qc == '"':
                            q += 1
                            break
                        q += 1
                else:
                    while q < line_end:
                        if text[q] == "'":
                            if q + 1 < line_end and text[q + 1] == "'":
                                q += 2
                                continue
                            q += 1
                            break
                        q += 1
                continue
            if c == "#" and q > p and text[q - 1] in (" ", "\t"):
                return False
            if c == "[" or c == "{":
                depth += 1
            elif c == "]" or c == "}":
                depth -= 1
                if depth == 0:
                    q += 1
                    while q < line_end and text[q] in (" ", "\t"):
                        q += 1
                    return q < line_end and text[q] == ":" and (
                        q + 1 == line_end or text[q + 1] in (" ", "\t")
                    )
                if depth < 0:
                    return False
            q += 1
        return False
    return _line_has_uncommented_block_colon(text, p, line_end)


def _normalize_yaml_workflow_stdlib_core(
    text: str,
    *,
    start_pos: int = 0,
    start_lf_line: int = 1,
    start_line_start: int | None = None,
    start_line_key_col: int | None = None,
    stop_at_dedent: int | None = None,
    stop_after_pos: int | None = None,
    no_close_until: dict[str, int] | None = None,
    amp_non_quote_until: int = -1,
    blk_amp_non_block_until: int = -1,
    flow_until: int = -1,
    dq_post_dedent_until: int = -1,
    v11_closed_quotes: set[int] | None = None,
    v11_quoted_spans: dict[int, int] | None = None,
    post_dedent_flow_revisited: set[int] | None = None,
) -> tuple[str, list[int], int, int, bool, int, int, int, int]:
    """Core O(N) YAML 1.2 / pure-YAML-1.1 lexical scanner used by Layer 2.

    When ``stop_at_dedent is None`` (outer pass), scans the full document in
    YAML 1.2 mode and spawns non-recursive (depth <= 1) pure-YAML-1.1 inner
    passes on ambiguous ``&anchor:`` + ``?`` block-plain lines using dual
    monotonic watermarks (<= 3N worst-case time).
    """
    n = len(text)
    out_chars: list[str] = []
    out_lines: list[int] = []
    append_ch = out_chars.append
    extend_ln = out_lines.extend

    i = start_pos
    lf_line = start_lf_line
    line_start = start_pos if start_line_start is None else start_line_start
    line_sp_indent = 0
    line_has_tab = False
    at_line_indent = start_pos == line_start
    fresh_line = False

    flow_depth = 0
    flow_in_value: list[bool] = []
    outer_flow_open_pos: list[int] = []
    pending_parent_indent: int | None = None
    pending_amp_colon_parent: int | None = None
    amp_colon_parent_indent: int | None = None
    pending_amp_block_col: int | None = None
    line_key_col: int | None = start_line_key_col
    block_val_on_line = False
    prev_was_json_like = False
    is_outer = stop_at_dedent is None and stop_after_pos is None
    at_doc_start = is_outer
    if no_close_until is None:
        no_close_until = {'"': -1, "'": -1}
    post_dedent_no_close_until: dict[str, int] | None = None
    post_dedent_amp_non_quote_until = -1
    post_dedent_blk_amp_non_block_until = -1
    qmark_dual_until = -1
    inner_no_close_until: dict[str, int] = {'"': -1, "'": -1} if is_outer else no_close_until
    inner_amp_non_quote_until = -1
    inner_blk_amp_non_block_until = -1
    inner_flow_until = -1
    inner_dq_post_dedent_until = -1
    inner_v11_closed_quotes: set[int] | None = set() if is_outer else None
    inner_v11_quoted_spans: dict[int, int] | None = {} if is_outer else None
    inner_post_dedent_flow_revisited: set[int] | None = set() if is_outer else None
    shadow_no_close_until: dict[str, int] = {'"': -1, "'": -1} if is_outer else no_close_until
    shadow_amp_non_quote_until = -1
    shadow_flow_until = -1
    shadow_past_until = -1
    block_stop_pos: int | None = None
    block_stop_lf = start_lf_line
    saw_comment_block = False
    invalid_v12 = False

    eol_search = _YAML_EOL_RE.search
    flow_plain_search = _YAML_FLOW_PLAIN_STOP_RE.search
    block_plain_search = _YAML_BLOCK_PLAIN_STOP_RE.search

    if is_outer:
        last_sh_ls = -1
        last_sh_key_col: int | None = None
        last_flush_ls = -1
        last_flush_eol = -1
        shadow_line_scanned_until = -1
        shadow_eof_until = -1
        last_sh_end = -1
        last_sh_end_lf = 1

        def _extend_stop_past_trailing_colon(q_pos: int, base_stop: int) -> int:
            nonlocal shadow_eof_until
            q_open = (
                inner_v11_quoted_spans.pop(q_pos, -1)
                if inner_v11_quoted_spans is not None
                else -1
            )
            if (
                outer_flow_open_pos
                and q_open >= 0
                and q_open < outer_flow_open_pos[-1] < q_pos
            ):
                if q_pos >= shadow_eof_until:
                    shadow_eof_until = n
                    return n
                return base_stop
            p = q_pos + 1
            while p < n and text[p] in (" ", "\t"):
                p += 1
            if not (
                p < n
                and text[p] == ":"
                and (
                    p + 1 == n
                    or text[p + 1] in (" ", "\t")
                    or text[p + 1] in _YAML_LINE_BREAKS
                )
            ):
                return base_stop
            p += 1
            props = 0
            while p < n:
                c = text[p]
                if c in (" ", "\t"):
                    p += 1
                    continue
                if c in _YAML_LINE_BREAKS:
                    p, _ = _advance_yaml_linebreak(text, p, 1)
                    continue
                if c == "#":
                    m_c = eol_search(text, p + 1)
                    p = n if m_c is None else m_c.start()
                    continue
                if props < 2 and c in ("&", "!"):
                    props += 1
                    if c == "!" and p + 1 < n and text[p + 1] == "<":
                        p += 2
                        while p < n and text[p] != ">" and text[p] not in _YAML_LINE_BREAKS:
                            p += 1
                        if p < n and text[p] == ">":
                            p += 1
                    else:
                        p += 1
                        while p < n and text[p] not in _YAML_NODE_PROP_STOPS:
                            p += 1
                    continue
                break
            return max(base_stop, p)

        def _run_v11_shadow(
            q_pos: int,
            q_lf: int,
            stop_pos: int,
            q_line_start: int,
            *,
            skip_first: bool = True,
        ) -> tuple[str, list[int]]:
            nonlocal shadow_amp_non_quote_until, shadow_flow_until, shadow_past_until
            nonlocal last_sh_ls, last_sh_key_col, last_sh_end, last_sh_end_lf
            if q_line_start != last_sh_ls:
                kp = q_line_start
                while kp < n:
                    while kp < n and text[kp] in (" ", "\t"):
                        kp += 1
                    if (
                        kp < n
                        and text[kp] in ("-", "?", ":")
                        and kp + 1 < n
                        and text[kp + 1] in (" ", "\t")
                    ):
                        kp += 1
                        continue
                    break
                last_sh_ls = q_line_start
                last_sh_key_col = (
                    kp - q_line_start
                    if kp < n and text[kp] not in _YAML_LINE_BREAKS
                    else None
                )
            (
                sh_norm,
                sh_lines,
                last_sh_end,
                last_sh_end_lf,
                _,
                shadow_amp_non_quote_until,
                _,
                shadow_flow_until,
                shadow_past_until,
            ) = _normalize_yaml_workflow_stdlib_core(
                text,
                start_pos=q_pos + 1 if skip_first else q_pos,
                start_lf_line=q_lf,
                start_line_start=q_line_start,
                start_line_key_col=last_sh_key_col,
                stop_after_pos=stop_pos,
                no_close_until=shadow_no_close_until,
                amp_non_quote_until=shadow_amp_non_quote_until,
                flow_until=shadow_flow_until,
                dq_post_dedent_until=shadow_past_until,
                v11_closed_quotes=inner_v11_closed_quotes,
                v11_quoted_spans=inner_v11_quoted_spans,
            )
            return sh_norm, sh_lines

        def _flush_swallowed_v11_quotes(
            scan_start: int,
            scan_end: int,
            scan_lf: int,
            stop_pos: int | None,
            scan_line_start: int,
        ) -> None:
            nonlocal last_flush_ls, last_flush_eol, shadow_line_scanned_until
            if not inner_v11_closed_quotes or scan_start >= scan_end:
                return
            seg = text[scan_start:scan_end]
            if '"' not in seg and "'" not in seg:
                return
            first_q = -1
            first_q_lf = scan_lf
            first_q_ls = scan_line_start
            cur_lf = scan_lf
            cur_ls = scan_line_start
            q_scan = scan_start
            while q_scan < scan_end:
                qc = text[q_scan]
                if qc == "\n":
                    q_scan += 1
                    cur_lf += 1
                    cur_ls = q_scan
                    continue
                if qc in _YAML_LINE_BREAKS:
                    q_scan, cur_lf = _advance_yaml_linebreak(text, q_scan, cur_lf, scan_end)
                    cur_ls = q_scan
                    continue
                if qc in ('"', "'") and q_scan in inner_v11_closed_quotes:
                    inner_v11_closed_quotes.discard(q_scan)
                    if first_q < 0:
                        first_q = q_scan
                        first_q_lf = cur_lf
                        first_q_ls = cur_ls
                q_scan += 1
            if first_q >= 0:
                if stop_pos is None:
                    if cur_ls != last_flush_ls:
                        m_stop = eol_search(text, scan_end)
                        last_flush_ls = cur_ls
                        last_flush_eol = n if m_stop is None else m_stop.start()
                    base_stop = last_flush_eol
                else:
                    base_stop = stop_pos
                eff_stop = _extend_stop_past_trailing_colon(first_q, base_stop)
                if eff_stop <= shadow_line_scanned_until:
                    return
                shadow_line_scanned_until = eff_stop
                sh_norm, sh_lines = _run_v11_shadow(first_q, first_q_lf, eff_stop, first_q_ls)
                if sh_norm:
                    if out_chars:
                        sep_ln = sh_lines[0]
                        append_ch(_YAML_TOKEN_SEP)
                        extend_ln([sep_ln, sep_ln, sep_ln])
                    append_ch(sh_norm)
                    extend_ln(sh_lines)

    while i < n:
        if stop_after_pos is not None and i > stop_after_pos and (flow_depth == 0 or stop_after_pos < flow_until):
            break
        # ── EXPECT_TOKEN mode ────────────────────────────────────────────────
        if at_line_indent:
            sp = i
            while sp < n and text[sp] == " ":
                sp += 1
            line_sp_indent = sp - line_start
            ws = sp
            while ws < n and text[ws] in (" ", "\t"):
                ws += 1
            line_has_tab = ws > sp
            i = ws
            at_line_indent = False
            fresh_line = True
            if i >= n:
                break

        ch = text[i]

        # Line break in EXPECT_TOKEN
        if ch == "\n":
            i += 1
            lf_line += 1
            line_start = i
            at_line_indent = True
            if flow_depth == 0:
                line_key_col = None
                block_val_on_line = False
                pending_amp_colon_parent = None
            continue
        if ch in _YAML_LINE_BREAKS:
            i, lf_line = _advance_yaml_linebreak(text, i, lf_line)
            line_start = i
            at_line_indent = True
            if flow_depth == 0:
                line_key_col = None
                block_val_on_line = False
                pending_amp_colon_parent = None
            continue

        # Horizontal whitespace in EXPECT_TOKEN
        if ch == " " or ch == "\t":
            i += 1
            continue

        # Comment in EXPECT_TOKEN (YAML 1.1/1.2 [77]: '#' requires preceding whitespace or SOL)
        if ch == "#" and (i == line_start or text[i - 1] in (" ", "\t")):
            if stop_at_dedent is not None and flow_depth == 0 and block_stop_pos is None:
                saw_comment_block = True
            m = eol_search(text, i + 1)
            cmt_end = n if m is None else m.start()
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(i + 1, cmt_end, lf_line, cmt_end, line_start)
            i = cmt_end
            continue

        col = i - line_start

        # Document markers (--- / ...) at column 0
        if col == 0 and (ch == "-" or ch == ".") and _is_doc_marker_at(text, i, n):
            if stop_at_dedent is not None:
                if flow_depth > 0 and block_stop_pos is not None:
                    flow_until = max(flow_until, line_start)
                if block_stop_pos is None:
                    block_stop_pos = line_start
                    block_stop_lf = lf_line
                break
            if stop_after_pos is not None:
                if flow_depth > 0 and line_start > stop_after_pos:
                    flow_until = max(flow_until, line_start)
                break
            i += 3
            flow_depth = 0
            flow_in_value.clear()
            outer_flow_open_pos.clear()
            pending_parent_indent = None
            pending_amp_colon_parent = None
            amp_colon_parent_indent = None
            pending_amp_block_col = None
            line_key_col = None
            block_val_on_line = False
            prev_was_json_like = False
            at_doc_start = True
            if is_outer:
                shadow_line_scanned_until = -1
                shadow_eof_until = -1
                last_flush_ls = -1
            continue

        # YAML directives (%YAML, %TAG) at column 0 in block context before/between docs
        if col == 0 and flow_depth == 0 and ch == "%" and at_doc_start:
            m = eol_search(text, i + 1)
            dir_end = n if m is None else m.start()
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(i + 1, dir_end, lf_line, dir_end, line_start)
            i = dir_end
            continue

        if fresh_line:
            fresh_line = False
            if stop_at_dedent is not None:
                if (
                    line_sp_indent < stop_at_dedent
                    or (line_sp_indent == stop_at_dedent and not line_has_tab)
                ):
                    if block_stop_pos is None:
                        block_stop_pos = line_start
                        block_stop_lf = lf_line
                    if flow_depth == 0 or block_stop_pos < flow_until:
                        break
                elif flow_depth == 0 and block_stop_pos is not None and line_start < dq_post_dedent_until:
                    break
        if stop_at_dedent is not None and saw_comment_block and flow_depth == 0 and block_stop_pos is None:
            invalid_v12 = True

        # In block context at the start of a new line, dedenting to/past pending_parent_indent
        # closes the pending block container (except block scalar '|' / '>' at col == parent,
        # '-' handled below, or YAML 1.2 tab separation after s-indent(n)).
        if (
            flow_depth == 0
            and line_key_col is None
            and pending_parent_indent is not None
            and not (
                col > pending_parent_indent
                or (col == pending_parent_indent and ch in ("|", ">"))
                or (line_sp_indent == pending_parent_indent and line_has_tab)
            )
        ):
            pending_parent_indent = None
            pending_amp_block_col = None

        if (
            flow_depth == 0
            and line_key_col is None
            and amp_colon_parent_indent is not None
            and not (
                col > amp_colon_parent_indent
                or (line_sp_indent == amp_colon_parent_indent and line_has_tab)
            )
        ):
            amp_colon_parent_indent = None

        # Flow collection openers
        if ch == "[" or ch == "{":
            if flow_depth == 0 and line_key_col is None:
                line_key_col = col
            flow_depth += 1
            flow_in_value.append(False)
            if is_outer:
                outer_flow_open_pos.append(i)
            pending_amp_colon_parent = None
            amp_colon_parent_indent = None
            pending_amp_block_col = None
            block_val_on_line = False
            prev_was_json_like = False
            at_doc_start = False
            i += 1
            continue

        # Flow collection closers (only when inside a flow collection)
        if (ch == "]" or ch == "}") and flow_depth > 0:
            flow_depth -= 1
            if flow_in_value:
                flow_in_value.pop()
            if is_outer and outer_flow_open_pos:
                outer_flow_open_pos.pop()
            prev_was_json_like = True
            at_doc_start = False
            if flow_depth == 0:
                pending_parent_indent = None
                pending_amp_colon_parent = None
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                block_val_on_line = False
                if stop_at_dedent is not None and block_stop_pos is not None:
                    flow_until = max(flow_until, i + 1)
                    break
                if stop_after_pos is not None and i >= stop_after_pos:
                    if i > stop_after_pos:
                        flow_until = max(flow_until, i + 1)
                    i += 1
                    break
            i += 1
            continue

        # Flow entry separator
        if ch == "," and flow_depth > 0:
            if flow_in_value:
                flow_in_value[-1] = False
            prev_was_json_like = False
            at_doc_start = False
            i += 1
            continue

        # Block sequence entry '-' (block context only)
        if ch == "-" and flow_depth == 0 and (
            i + 1 == n or text[i + 1] in (" ", "\t") or text[i + 1] in _YAML_LINE_BREAKS
        ):
            pending_parent_indent = max(col, stop_at_dedent) if stop_at_dedent is not None else col
            pending_amp_colon_parent = None
            amp_colon_parent_indent = None
            pending_amp_block_col = None
            line_key_col = None
            block_val_on_line = False
            prev_was_json_like = False
            at_doc_start = False
            i += 1
            continue

        # Explicit mapping key '?'
        if ch == "?" and (
            flow_depth > 0
            or i + 1 == n
            or text[i + 1] in (" ", "\t")
            or text[i + 1] in _YAML_LINE_BREAKS
        ):
            if flow_depth == 0:
                pending_parent_indent = max(col, stop_at_dedent) if stop_at_dedent is not None else col
                pending_amp_colon_parent = None
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                line_key_col = None
                block_val_on_line = False
            elif flow_in_value:
                flow_in_value[-1] = False
            prev_was_json_like = flow_depth > 0
            at_doc_start = False
            i += 1
            continue

        # Mapping value indicator ':'
        if ch == ":" and (
            (flow_depth > 0 and prev_was_json_like)
            or i + 1 == n
            or text[i + 1] in (" ", "\t")
            or text[i + 1] in _YAML_LINE_BREAKS
            or (flow_depth > 0 and text[i + 1] in _YAML_FLOW_INDICATORS)
        ):
            if flow_depth == 0:
                if stop_at_dedent is not None and block_stop_pos is None:
                    invalid_v12 = True
                _col_parent = line_key_col if line_key_col is not None else col
                pending_parent_indent = (
                    max(_col_parent, stop_at_dedent) if stop_at_dedent is not None else _col_parent
                )
                amp_colon_parent_indent = pending_amp_colon_parent
                pending_amp_colon_parent = None
                pending_amp_block_col = None
                line_key_col = None
                block_val_on_line = True
            elif flow_in_value:
                flow_in_value[-1] = True
            prev_was_json_like = flow_depth > 0
            at_doc_start = False
            i += 1
            continue

        # Node properties: &anchor, *alias, !tag / !<verbatim>
        if ch == "&":
            if flow_depth == 0:
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                if line_key_col is None and not block_val_on_line:
                    line_key_col = col
            k = i + 1
            first_colon = -1
            in_flow_val = bool(flow_in_value and flow_in_value[-1])
            while k < n and text[k] not in _YAML_NODE_PROP_STOPS:
                if text[k] == ":":
                    if flow_depth == 0:
                        if not block_val_on_line and (
                            k + 1 == n
                            or text[k + 1] in (" ", "\t")
                            or text[k + 1] in _YAML_LINE_BREAKS
                        ):
                            if not is_outer:
                                break
                            _blk_lim = (
                                post_dedent_blk_amp_non_block_until
                                if block_stop_pos is not None
                                else blk_amp_non_block_until
                            )
                            if pending_parent_indent is not None and k >= _blk_lim:
                                b_pos = k + 1
                                b_line_start = line_start
                                b_crossed_nl = False
                                b_saw_tag = False
                                while b_pos < n:
                                    bc = text[b_pos]
                                    if bc in (" ", "\t"):
                                        b_pos += 1
                                        continue
                                    if bc in _YAML_LINE_BREAKS:
                                        b_pos, _ = _advance_yaml_linebreak(text, b_pos, 1)
                                        b_line_start = b_pos
                                        b_crossed_nl = True
                                        continue
                                    if bc == "#":
                                        m = eol_search(text, b_pos + 1)
                                        b_pos = n if m is None else m.start()
                                        continue
                                    if bc == "!" and not b_saw_tag:
                                        b_saw_tag = True
                                        if b_pos + 1 < n and text[b_pos + 1] == "<":
                                            b_pos += 2
                                            while (
                                                b_pos < n
                                                and text[b_pos] != ">"
                                                and text[b_pos] not in _YAML_LINE_BREAKS
                                            ):
                                                b_pos += 1
                                            if b_pos < n and text[b_pos] == ">":
                                                b_pos += 1
                                        else:
                                            b_pos += 1
                                            while b_pos < n and text[b_pos] not in _YAML_NODE_PROP_STOPS:
                                                b_pos += 1
                                        continue
                                    break
                                if (
                                    b_pos < n
                                    and text[b_pos] in ("|", ">")
                                    and (not b_crossed_nl or b_pos - b_line_start >= pending_parent_indent)
                                    and _parse_yaml_block_header(text, b_pos) is not None
                                ):
                                    if col > pending_parent_indent:
                                        pending_amp_block_col = col
                                    k += 1
                                    continue
                                if block_stop_pos is not None:
                                    post_dedent_blk_amp_non_block_until = max(
                                        post_dedent_blk_amp_non_block_until, b_pos
                                    )
                                else:
                                    blk_amp_non_block_until = max(blk_amp_non_block_until, b_pos)
                            if pending_parent_indent is not None:
                                pending_amp_colon_parent = pending_parent_indent
                            break
                    elif (
                        (
                            not in_flow_val
                            and k
                            < (
                                post_dedent_amp_non_quote_until
                                if block_stop_pos is not None
                                else amp_non_quote_until
                            )
                        )
                        or k + 1 == n
                        or text[k + 1] in (" ", "\t")
                        or text[k + 1] in _YAML_LINE_BREAKS
                        or text[k + 1] in _YAML_FLOW_INDICATORS
                        or text[k + 1] in ('"', "'")
                    ):
                        if first_colon >= 0:
                            suffix = text[first_colon + 1 : k]
                            if suffix:
                                if out_chars:
                                    append_ch(_YAML_TOKEN_SEP)
                                    extend_ln([lf_line, lf_line, lf_line])
                                append_ch(suffix)
                                extend_ln([lf_line] * len(suffix))
                        break
                    elif not in_flow_val and first_colon < 0:
                        first_colon = k
                k += 1
            else:
                if first_colon >= 0:
                    q_pos = k
                    saw_tag = False
                    while q_pos < n:
                        qc = text[q_pos]
                        if qc in (" ", "\t") or qc in _YAML_LINE_BREAKS:
                            q_pos += 1
                            continue
                        if qc == "#":
                            m = eol_search(text, q_pos + 1)
                            q_pos = n if m is None else m.start()
                            continue
                        if qc == "!" and not saw_tag:
                            saw_tag = True
                            if q_pos + 1 < n and text[q_pos + 1] == "<":
                                q_pos += 2
                                while q_pos < n and text[q_pos] != ">" and text[q_pos] not in _YAML_LINE_BREAKS:
                                    q_pos += 1
                                if q_pos < n and text[q_pos] == ">":
                                    q_pos += 1
                            else:
                                q_pos += 1
                                while q_pos < n and text[q_pos] not in _YAML_NODE_PROP_STOPS:
                                    q_pos += 1
                            continue
                        break
                    if q_pos >= n or text[q_pos] not in ('"', "'"):
                        if block_stop_pos is not None:
                            post_dedent_amp_non_quote_until = max(post_dedent_amp_non_quote_until, q_pos)
                        else:
                            amp_non_quote_until = max(amp_non_quote_until, q_pos)
                        k = first_colon
                    else:
                        suffix = text[first_colon + 1 : k]
                        if suffix:
                            if out_chars:
                                append_ch(_YAML_TOKEN_SEP)
                                extend_ln([lf_line, lf_line, lf_line])
                            append_ch(suffix)
                            extend_ln([lf_line] * len(suffix))
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(i + 1, k, lf_line, None, line_start)
            prev_was_json_like = flow_depth > 0
            i = k
            continue

        if ch == "*":
            if flow_depth == 0 and line_key_col is None:
                line_key_col = col
            k = i + 1
            while k < n and text[k] not in _YAML_NODE_PROP_STOPS:
                if text[k] == ":" and (
                    flow_depth > 0
                    or k + 1 == n
                    or text[k + 1] in (" ", "\t")
                    or text[k + 1] in _YAML_LINE_BREAKS
                ):
                    break
                k += 1
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(i + 1, k, lf_line, None, line_start)
            if flow_depth == 0:
                pending_parent_indent = None
                pending_amp_colon_parent = None
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                block_val_on_line = False
            prev_was_json_like = flow_depth > 0
            at_doc_start = False
            i = k
            continue

        if ch == "!":
            if flow_depth == 0 and line_key_col is None:
                line_key_col = col
            if i + 1 < n and text[i + 1] == "<":
                k = i + 2
                while k < n and text[k] != ">" and text[k] not in _YAML_LINE_BREAKS:
                    k += 1
                if k < n and text[k] == ">":
                    k += 1
            else:
                k = i + 1
                while k < n and text[k] not in _YAML_NODE_PROP_STOPS:
                    k += 1
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(i + 1, k, lf_line, None, line_start)
            prev_was_json_like = flow_depth > 0
            i = k
            continue

        # ── BLOCK_SCALAR mode (| / >) ────────────────────────────────────────
        if (
            (ch == "|" or ch == ">")
            and flow_depth == 0
            and (pending_parent_indent is not None or at_doc_start)
        ):
            hdr = _parse_yaml_block_header(text, i)
            if hdr is not None:
                explicit_indent, _emit_end, hdr_line_end = hdr
                blk_amp_col = pending_amp_block_col if is_outer else None
                pending_amp_block_col = None
                blk_v11_chunks: list[tuple[str, list[int]]] = []
                first_blk_v11_q = -1
                first_blk_v11_q_lf = lf_line
                first_blk_v11_q_ls = line_start
                if is_outer and inner_v11_closed_quotes and i + 1 < hdr_line_end:
                    hdr_seg = text[i + 1 : hdr_line_end]
                    if '"' in hdr_seg or "'" in hdr_seg:
                        q_scan = i + 1
                        while q_scan < hdr_line_end:
                            if text[q_scan] in ('"', "'") and q_scan in inner_v11_closed_quotes:
                                inner_v11_closed_quotes.discard(q_scan)
                                if first_blk_v11_q < 0:
                                    first_blk_v11_q = q_scan
                                    first_blk_v11_q_lf = lf_line
                                    first_blk_v11_q_ls = line_start
                            q_scan += 1
                block_base_indent = pending_parent_indent if pending_parent_indent is not None else 0
                if stop_at_dedent is not None and block_base_indent < stop_at_dedent:
                    block_base_indent = stop_at_dedent
                block_content_indent: int | None = (
                    block_base_indent + explicit_indent if explicit_indent is not None else None
                )
                if hdr_line_end < n:
                    if text[hdr_line_end] == "\n":
                        i = hdr_line_end + 1
                        lf_line += 1
                    else:
                        i, lf_line = _advance_yaml_linebreak(text, hdr_line_end, lf_line)
                else:
                    i = n
                line_start = i
                started_block_token = False

                while i < n:
                    if stop_after_pos is not None and i > stop_after_pos and i < dq_post_dedent_until:
                        break
                    sp = i
                    while sp < n and text[sp] == " ":
                        sp += 1
                    sp_indent = sp - i
                    m = eol_search(text, sp)
                    k = n if m is None else m.start()

                    # Blank / spaces-only line inside block scalar
                    if sp == k:
                        if started_block_token:
                            append_ch("\n")
                            out_lines.append(lf_line)
                        if k < n:
                            if text[k] == "\n":
                                i = k + 1
                                lf_line += 1
                            else:
                                i, lf_line = _advance_yaml_linebreak(text, k, lf_line)
                        else:
                            i = n
                        line_start = i
                        continue

                    # Column-0 document marker unconditionally ends block scalar
                    if sp_indent == 0 and (text[sp] == "-" or text[sp] == ".") and _is_doc_marker_at(text, sp, n):
                        break

                    if block_content_indent is None:
                        if sp_indent <= block_base_indent:
                            break
                        block_content_indent = sp_indent
                    elif sp_indent < block_content_indent:
                        break

                    if blk_amp_col is not None and (
                        sp_indent <= blk_amp_col
                        or (
                            explicit_indent is not None
                            and sp_indent < blk_amp_col + explicit_indent
                        )
                    ):
                        blk_amp_col = None
                        if line_start >= qmark_dual_until:
                            (
                                v11_norm,
                                v11_lines,
                                v11_end,
                                _v11_end_lf,
                                _v11_invalid_v12,
                                inner_amp_non_quote_until,
                                inner_blk_amp_non_block_until,
                                inner_flow_until,
                                inner_dq_post_dedent_until,
                            ) = _normalize_yaml_workflow_stdlib_core(
                                text,
                                start_pos=line_start,
                                start_lf_line=lf_line,
                                stop_at_dedent=block_base_indent,
                                no_close_until=inner_no_close_until,
                                amp_non_quote_until=inner_amp_non_quote_until,
                                blk_amp_non_block_until=inner_blk_amp_non_block_until,
                                flow_until=inner_flow_until,
                                dq_post_dedent_until=inner_dq_post_dedent_until,
                                v11_closed_quotes=inner_v11_closed_quotes,
                                v11_quoted_spans=inner_v11_quoted_spans,
                                post_dedent_flow_revisited=inner_post_dedent_flow_revisited,
                            )
                            qmark_dual_until = max(qmark_dual_until, v11_end)
                            if v11_norm:
                                blk_v11_chunks.append((v11_norm, v11_lines))

                    # Literal block scalar content line (NO escape decoding, NO comment stripping)
                    if not started_block_token:
                        if out_chars:
                            append_ch(_YAML_TOKEN_SEP)
                            extend_ln([lf_line, lf_line, lf_line])
                        started_block_token = True
                    seg = text[i + block_content_indent : k]
                    if seg:
                        append_ch(seg)
                        extend_ln([lf_line] * len(seg))
                        if is_outer and inner_v11_closed_quotes and ('"' in seg or "'" in seg):
                            q_scan = i + block_content_indent
                            while q_scan < k:
                                if text[q_scan] in ('"', "'") and q_scan in inner_v11_closed_quotes:
                                    inner_v11_closed_quotes.discard(q_scan)
                                    if first_blk_v11_q < 0:
                                        first_blk_v11_q = q_scan
                                        first_blk_v11_q_lf = lf_line
                                        first_blk_v11_q_ls = line_start
                                q_scan += 1
                    if (
                        v11_closed_quotes is not None
                        and seg
                        and ('"' in seg or "'" in seg)
                        and (
                            (stop_after_pos is not None and k > stop_after_pos)
                            or (stop_at_dedent is not None and block_stop_pos is not None)
                        )
                    ):
                        q_scan = (
                            max(sp, stop_after_pos + 1)
                            if stop_after_pos is not None
                            else sp
                        )
                        while q_scan < k:
                            if text[q_scan] in ('"', "'"):
                                v11_closed_quotes.add(q_scan)
                            q_scan += 1
                    if k < n:
                        append_ch("\n")
                        out_lines.append(lf_line)
                        if text[k] == "\n":
                            i = k + 1
                            lf_line += 1
                        else:
                            i, lf_line = _advance_yaml_linebreak(text, k, lf_line)
                        line_start = i
                    else:
                        i = n
                        break

                pending_parent_indent = None
                pending_amp_colon_parent = None
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                line_key_col = None
                block_val_on_line = False
                prev_was_json_like = False
                at_doc_start = False
                if blk_v11_chunks:
                    for v11_norm, v11_lines in blk_v11_chunks:
                        if out_chars:
                            sep_ln = v11_lines[0]
                            append_ch(_YAML_TOKEN_SEP)
                            extend_ln([sep_ln, sep_ln, sep_ln])
                        append_ch(v11_norm)
                        extend_ln(v11_lines)
                if first_blk_v11_q >= 0:
                    blk_stop = _extend_stop_past_trailing_colon(
                        first_blk_v11_q, max(i - 1, first_blk_v11_q)
                    )
                    blk_rem = first_blk_v11_q + 1
                    while (
                        blk_rem <= blk_stop
                        and blk_rem < n
                        and (text[blk_rem] in (" ", "\t") or text[blk_rem] in _YAML_LINE_BREAKS)
                    ):
                        blk_rem += 1
                    if blk_rem <= blk_stop and blk_rem < n:
                        sh_norm, sh_lines = _run_v11_shadow(
                            first_blk_v11_q, first_blk_v11_q_lf, blk_stop, first_blk_v11_q_ls
                        )
                        if sh_norm:
                            if out_chars:
                                sep_ln = sh_lines[0]
                                append_ch(_YAML_TOKEN_SEP)
                                extend_ln([sep_ln, sep_ln, sep_ln])
                            append_ch(sh_norm)
                            extend_ln(sh_lines)
                if stop_after_pos is not None and i > stop_after_pos:
                    dq_post_dedent_until = max(dq_post_dedent_until, i)
                at_line_indent = True
                continue

        # ── DOUBLE_QUOTED / SINGLE_QUOTED modes ──────────────────────────────
        if ch == '"' or ch == "'":
            if flow_depth == 0 and line_key_col is None:
                line_key_col = col
            close_pos: int | None = None
            if block_stop_pos is not None:
                if post_dedent_no_close_until is None:
                    post_dedent_no_close_until = {'"': -1, "'": -1}
                nc_map = post_dedent_no_close_until
            else:
                nc_map = no_close_until
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                sq_run_end = i + 2
                while sq_run_end < n and text[sq_run_end] == "'":
                    sq_run_end += 1
                if (sq_run_end - i) % 2 == 0:
                    if _is_valid_yaml_quote_closer(text, sq_run_end - 1, n, flow_depth):
                        close_pos = sq_run_end - 1
                elif sq_run_end - 1 >= nc_map[ch]:
                    close_pos, scanned_to = _scan_quoted_scalar_end(text, i, n, flow_depth)
                    if close_pos is None and scanned_to > nc_map[ch]:
                        nc_map[ch] = scanned_to
            elif i >= nc_map[ch]:
                close_pos, scanned_to = _scan_quoted_scalar_end(text, i, n, flow_depth)
                if close_pos is None and scanned_to > nc_map[ch]:
                    nc_map[ch] = scanned_to
            if close_pos is not None:
                orig_i = i
                tok_start_lf = lf_line
                if stop_at_dedent is not None and block_stop_pos is None:
                    q_pos = i + 1
                    q_lf = tok_start_lf
                    while q_pos < close_pos:
                        m_q = eol_search(text, q_pos, close_pos)
                        if m_q is None:
                            break
                        q_lb = m_q.start()
                        if text[q_lb] == "\n":
                            q_ls = q_lb + 1
                            q_lf += 1
                        else:
                            q_ls, q_lf = _advance_yaml_linebreak(text, q_lb, q_lf, close_pos)
                        q_sp = q_ls
                        while q_sp < close_pos and text[q_sp] == " ":
                            q_sp += 1
                        q_sp_ind = q_sp - q_ls
                        q_ws = q_sp
                        while q_ws < close_pos and text[q_ws] in (" ", "\t"):
                            q_ws += 1
                        q_htab = q_ws > q_sp
                        if (
                            q_ws <= close_pos
                            and text[q_ws] not in _YAML_LINE_BREAKS
                            and (text[q_ws] != "#" or eol_search(text, q_ws, close_pos) is None)
                            and (q_sp_ind < stop_at_dedent or (q_sp_ind == stop_at_dedent and not q_htab))
                        ):
                            block_stop_pos = q_ls
                            block_stop_lf = q_lf
                            break
                        q_pos = q_ws
                _dedent_multiline_colon = False
                if (
                    stop_at_dedent is not None
                    and block_stop_pos is not None
                    and flow_depth == 0
                    and eol_search(text, orig_i + 1, close_pos) is not None
                ):
                    _dc = close_pos + 1
                    while _dc < n and text[_dc] in (" ", "\t"):
                        _dc += 1
                    if _dc < n and text[_dc] == ":" and (
                        _dc + 1 == n
                        or text[_dc + 1] in (" ", "\t")
                        or text[_dc + 1] in _YAML_LINE_BREAKS
                    ):
                        _dedent_multiline_colon = True
                if (
                    not _dedent_multiline_colon
                    and v11_closed_quotes is not None
                    and (
                        stop_at_dedent is not None
                        or (stop_after_pos is not None and close_pos > stop_after_pos)
                    )
                ):
                    v11_closed_quotes.add(close_pos)
                    if v11_quoted_spans is not None:
                        v11_quoted_spans[close_pos] = orig_i
                first_inner_v11_q = -1
                first_inner_v11_q_lf = tok_start_lf
                first_inner_v11_q_ls = line_start
                if is_outer and inner_v11_closed_quotes:
                    if orig_i in inner_v11_closed_quotes:
                        inner_v11_closed_quotes.discard(orig_i)
                        first_inner_v11_q = orig_i
                        first_inner_v11_q_lf = tok_start_lf
                        first_inner_v11_q_ls = line_start
                    else:
                        inner_raw = text[orig_i + 1 : close_pos]
                        if '"' in inner_raw or "'" in inner_raw:
                            q_scan = orig_i + 1
                            q_scan_lf = tok_start_lf
                            q_scan_ls = line_start
                            while q_scan < close_pos:
                                qc = text[q_scan]
                                if qc == "\n":
                                    q_scan += 1
                                    q_scan_lf += 1
                                    q_scan_ls = q_scan
                                    continue
                                if qc in _YAML_LINE_BREAKS:
                                    q_scan, q_scan_lf = _advance_yaml_linebreak(
                                        text, q_scan, q_scan_lf, close_pos
                                    )
                                    q_scan_ls = q_scan
                                    continue
                                if qc in ('"', "'") and q_scan in inner_v11_closed_quotes:
                                    inner_v11_closed_quotes.discard(q_scan)
                                    if first_inner_v11_q < 0:
                                        first_inner_v11_q = q_scan
                                        first_inner_v11_q_lf = q_scan_lf
                                        first_inner_v11_q_ls = q_scan_ls
                                q_scan += 1
                if close_pos > i + 1:
                    if out_chars:
                        append_ch(_YAML_TOKEN_SEP)
                        extend_ln([tok_start_lf, tok_start_lf, tok_start_lf])
                    chunk, chunk_lines, lf_line = _decode_yaml_escapes_stateless(
                        text, i + 1, close_pos, lf_line, decode_dq=(ch == '"'), decode_sq=(ch == "'")
                    )
                    if chunk:
                        append_ch(chunk)
                        extend_ln(chunk_lines)
                last_lb = close_pos
                while last_lb > i and text[last_lb - 1] not in _YAML_LINE_BREAKS:
                    last_lb -= 1
                if last_lb > i:
                    line_start = last_lb
                    if flow_depth == 0:
                        line_key_col = None
                revisit_flow_close = False
                if (
                    stop_at_dedent is not None
                    and block_stop_pos is not None
                    and flow_depth > 0
                    and post_dedent_flow_revisited is not None
                    and close_pos not in post_dedent_flow_revisited
                ):
                    q_prev = close_pos - 1
                    for _ in range(3):
                        ws_end = q_prev
                        while q_prev >= last_lb and text[q_prev] in (" ", "\t"):
                            q_prev -= 1
                        if q_prev < last_lb or text[q_prev] in ("[", "{", ",", ":", "?"):
                            post_dedent_flow_revisited.add(close_pos)
                            revisit_flow_close = True
                            break
                        if q_prev == ws_end:
                            break
                        if text[q_prev] == ">":
                            p_lt = q_prev - 1
                            while p_lt >= last_lb and text[p_lt] not in ("<", " ", "\t"):
                                p_lt -= 1
                            if p_lt > last_lb and text[p_lt] == "<" and text[p_lt - 1] == "!":
                                q_prev = p_lt - 2
                                continue
                            break
                        p_tok = q_prev
                        while p_tok >= last_lb and text[p_tok] not in (" ", "\t", "[", "{", ",", "]", "}"):
                            if (
                                text[p_tok] == ":"
                                and (
                                    p_tok == last_lb
                                    or text[p_tok - 1] in (" ", "\t", '"', "'", "]", "}")
                                )
                                and p_tok + 1 <= q_prev
                                and text[p_tok + 1] in ("&", "!")
                            ):
                                break
                            p_tok -= 1
                        if p_tok + 1 <= q_prev and text[p_tok + 1] in ("&", "!"):
                            q_prev = p_tok
                            continue
                        break
                i = close_pos if revisit_flow_close else close_pos + 1
                if flow_depth == 0:
                    pending_parent_indent = None
                    pending_amp_colon_parent = None
                    amp_colon_parent_indent = None
                    pending_amp_block_col = None
                    block_val_on_line = False
                prev_was_json_like = True
                at_doc_start = False
                if first_inner_v11_q >= 0:
                    dq_stop = _extend_stop_past_trailing_colon(first_inner_v11_q, close_pos)
                    sh_norm, sh_lines = _run_v11_shadow(
                        first_inner_v11_q, first_inner_v11_q_lf, dq_stop, first_inner_v11_q_ls
                    )
                    if sh_norm:
                        if out_chars:
                            sep_ln = sh_lines[0]
                            append_ch(_YAML_TOKEN_SEP)
                            extend_ln([sep_ln, sep_ln, sep_ln])
                        append_ch(sh_norm)
                        extend_ln(sh_lines)
                    if (
                        flow_depth == 0
                        and dq_stop < n
                        and last_sh_end > close_pos + 1
                        and last_sh_end < n
                        and last_sh_end >= shadow_eof_until
                        and last_sh_end >= shadow_flow_until
                    ):
                        shadow_eof_until = n
                        sh_ls = last_sh_end
                        while sh_ls > 0 and text[sh_ls - 1] not in _YAML_LINE_BREAKS:
                            sh_ls -= 1
                        sh2_norm, sh2_lines = _run_v11_shadow(
                            last_sh_end, last_sh_end_lf, n, sh_ls, skip_first=False
                        )
                        if sh2_norm:
                            if out_chars:
                                sep_ln = sh2_lines[0]
                                append_ch(_YAML_TOKEN_SEP)
                                extend_ln([sep_ln, sep_ln, sep_ln])
                            append_ch(sh2_norm)
                            extend_ln(sh2_lines)
                if stop_at_dedent is not None and block_stop_pos is not None and not revisit_flow_close:
                    if _dedent_multiline_colon:
                        break
                    if flow_depth > 0 and block_stop_pos < flow_until:
                        break
                    if flow_depth == 0 and i < dq_post_dedent_until:
                        break
                continue

            # Malformed unclosed quote: recover on the current line ONLY (stop before EOL,
            # whitespace+# comment, or flow indicator in flow context) so it never leaks
            # across lines, swallows comments, or blinds subsequent valid quotes.
            tok_start_lf = lf_line
            seg_start = i
            k = i + 1
            stop_fn = flow_plain_search if flow_depth > 0 else block_plain_search
            while k < n:
                m = stop_fn(text, k)
                if m is None:
                    k = n
                    break
                k = m.start()
                c = text[k]
                if c == "\n" or c in _YAML_LINE_BREAKS:
                    break
                if c == "#" and text[k - 1] in (" ", "\t"):
                    break
                if flow_depth > 0 and c in _YAML_FLOW_INDICATORS:
                    break
                k += 1
            trim_k = k
            while trim_k > seg_start and text[trim_k - 1] in (" ", "\t"):
                trim_k -= 1
            if trim_k > seg_start:
                if out_chars:
                    append_ch(_YAML_TOKEN_SEP)
                    extend_ln([tok_start_lf, tok_start_lf, tok_start_lf])
                seg = text[seg_start:trim_k]
                append_ch(seg)
                extend_ln([tok_start_lf] * len(seg))
            if is_outer and inner_v11_closed_quotes:
                _flush_swallowed_v11_quotes(seg_start, k, tok_start_lf, None, line_start)
            i = k
            if flow_depth == 0:
                pending_parent_indent = None
                pending_amp_colon_parent = None
                amp_colon_parent_indent = None
                pending_amp_block_col = None
                block_val_on_line = False
            prev_was_json_like = False
            at_doc_start = False
            continue

        # ── FLOW_PLAIN mode (flow_depth > 0) ─────────────────────────────────
        if flow_depth > 0:
            if out_chars:
                append_ch(_YAML_TOKEN_SEP)
                extend_ln([lf_line, lf_line, lf_line])
            hit_flow_cap = False
            first_fp_v11_q = -1
            first_fp_v11_q_lf = lf_line
            first_fp_v11_q_ls = line_start
            while i < n:
                seg_start = i
                stopped_inline = False
                while i < n:
                    m = flow_plain_search(text, i)
                    if m is None:
                        i = n
                        break
                    i = m.start()
                    c = text[i]
                    if c == "\n" or c in _YAML_LINE_BREAKS:
                        break
                    if c in _YAML_FLOW_INDICATORS:
                        stopped_inline = True
                        break
                    if c == ":" and (
                        i + 1 == n
                        or text[i + 1] in (" ", "\t")
                        or text[i + 1] in _YAML_FLOW_INDICATORS
                        or text[i + 1] in _YAML_LINE_BREAKS
                    ):
                        stopped_inline = True
                        break
                    if c == "#" and i > seg_start and text[i - 1] in (" ", "\t"):
                        stopped_inline = True
                        break
                    i += 1
                trim_end = i
                while trim_end > seg_start and text[trim_end - 1] in (" ", "\t"):
                    trim_end -= 1
                if trim_end > seg_start:
                    seg = text[seg_start:trim_end]
                    append_ch(seg)
                    extend_ln([lf_line] * len(seg))
                    if is_outer and inner_v11_closed_quotes and ('"' in seg or "'" in seg):
                        q_scan = seg_start
                        while q_scan < trim_end:
                            if text[q_scan] in ('"', "'") and q_scan in inner_v11_closed_quotes:
                                inner_v11_closed_quotes.discard(q_scan)
                                if first_fp_v11_q < 0:
                                    first_fp_v11_q = q_scan
                                    first_fp_v11_q_lf = lf_line
                                    first_fp_v11_q_ls = line_start
                            q_scan += 1
                    if (
                        v11_closed_quotes is not None
                        and ('"' in seg or "'" in seg)
                        and (
                            (stop_after_pos is not None and trim_end > stop_after_pos)
                            or (stop_at_dedent is not None and block_stop_pos is not None)
                        )
                    ):
                        q_scan = (
                            max(seg_start, stop_after_pos + 1)
                            if stop_after_pos is not None
                            else seg_start
                        )
                        while q_scan < trim_end:
                            if text[q_scan] in ('"', "'"):
                                v11_closed_quotes.add(q_scan)
                            q_scan += 1
                if stopped_inline or i >= n:
                    break

                # Line break inside FLOW_PLAIN: skip blank lines and inspect next non-blank line
                break_lf = lf_line
                if text[i] == "\n":
                    i += 1
                    lf_line += 1
                else:
                    i, lf_line = _advance_yaml_linebreak(text, i, lf_line)
                line_start = i
                continued = False
                while i < n:
                    sp_only = i
                    while sp_only < n and text[sp_only] == " ":
                        sp_only += 1
                    sp_ind = sp_only - line_start
                    sp = sp_only
                    while sp < n and text[sp] in (" ", "\t"):
                        sp += 1
                    h_tab = sp > sp_only
                    if sp >= n:
                        i = n
                        break
                    nxt_ch = text[sp]
                    if nxt_ch == "\n":
                        i = sp + 1
                        lf_line += 1
                        line_start = i
                        continue
                    if nxt_ch in _YAML_LINE_BREAKS:
                        i, lf_line = _advance_yaml_linebreak(text, sp, lf_line)
                        line_start = i
                        continue
                    if nxt_ch == "#":
                        i = sp
                        break
                    if stop_at_dedent is not None and (
                        sp_ind < stop_at_dedent or (sp_ind == stop_at_dedent and not h_tab)
                    ):
                        if block_stop_pos is None:
                            block_stop_pos = line_start
                            block_stop_lf = lf_line
                        if block_stop_pos < flow_until:
                            hit_flow_cap = True
                            break
                    if stop_after_pos is not None and line_start > stop_after_pos and stop_after_pos < flow_until:
                        hit_flow_cap = True
                        break
                    if sp == line_start and (nxt_ch == "-" or nxt_ch == ".") and _is_doc_marker_at(text, sp, n):
                        i = sp
                        break
                    if nxt_ch in _YAML_FLOW_INDICATORS:
                        i = sp
                        break
                    if nxt_ch == ":" and (
                        sp + 1 == n
                        or text[sp + 1] in (" ", "\t")
                        or text[sp + 1] in _YAML_FLOW_INDICATORS
                        or text[sp + 1] in _YAML_LINE_BREAKS
                    ):
                        i = sp
                        break
                    # Genuine FLOW_PLAIN continuation line!
                    append_ch("\n")
                    out_lines.append(break_lf)
                    i = sp
                    continued = True
                    break
                if not continued:
                    break

            if first_fp_v11_q >= 0:
                if line_start != last_flush_ls:
                    m_fp_eol = eol_search(text, i)
                    last_flush_ls = line_start
                    last_flush_eol = n if m_fp_eol is None else m_fp_eol.start()
                fp_stop = _extend_stop_past_trailing_colon(first_fp_v11_q, last_flush_eol)
                if fp_stop > shadow_line_scanned_until:
                    shadow_line_scanned_until = fp_stop
                    sh_norm, sh_lines = _run_v11_shadow(
                        first_fp_v11_q, first_fp_v11_q_lf, fp_stop, first_fp_v11_q_ls
                    )
                    if sh_norm:
                        if out_chars:
                            sep_ln = sh_lines[0]
                            append_ch(_YAML_TOKEN_SEP)
                            extend_ln([sep_ln, sep_ln, sep_ln])
                        append_ch(sh_norm)
                        extend_ln(sh_lines)
            if hit_flow_cap:
                break
            prev_was_json_like = False
            at_doc_start = False
            continue

        # ── BLOCK_PLAIN mode (flow_depth == 0) ───────────────────────────────
        if line_key_col is None:
            line_key_col = col
        if pending_parent_indent is not None:
            plain_parent_indent = pending_parent_indent
        elif at_doc_start:
            plain_parent_indent = -1
        else:
            plain_parent_indent = col
        if stop_at_dedent is not None and plain_parent_indent < stop_at_dedent:
            plain_parent_indent = stop_at_dedent

        if out_chars:
            append_ch(_YAML_TOKEN_SEP)
            extend_ln([lf_line, lf_line, lf_line])
        terminated_by_colon = False
        deferred_v11_chunks: list[tuple[str, list[int]]] = []
        first_swallowed_v11_q = -1
        first_swallowed_v11_q_lf = lf_line
        first_swallowed_v11_q_ls = line_start
        while i < n:
            if stop_after_pos is not None and i > stop_after_pos and i < dq_post_dedent_until:
                break
            seg_start = i
            stopped_inline = False
            while i < n:
                m = block_plain_search(text, i)
                if m is None:
                    i = n
                    break
                i = m.start()
                c = text[i]
                if c == "\n" or c in _YAML_LINE_BREAKS:
                    break
                if c == ":" and (
                    i + 1 == n or text[i + 1] in (" ", "\t") or text[i + 1] in _YAML_LINE_BREAKS
                ):
                    stopped_inline = True
                    terminated_by_colon = True
                    break
                if c == "#" and i > seg_start and text[i - 1] in (" ", "\t"):
                    stopped_inline = True
                    break
                i += 1
            trim_end = i
            while trim_end > seg_start and text[trim_end - 1] in (" ", "\t"):
                trim_end -= 1
            if trim_end > seg_start:
                seg = text[seg_start:trim_end]
                append_ch(seg)
                extend_ln([lf_line] * len(seg))
                if (
                    is_outer
                    and inner_v11_closed_quotes
                    and ('"' in seg or "'" in seg)
                ):
                    q_scan = seg_start
                    while q_scan < trim_end:
                        if text[q_scan] in ('"', "'") and q_scan in inner_v11_closed_quotes:
                            inner_v11_closed_quotes.discard(q_scan)
                            if first_swallowed_v11_q < 0:
                                first_swallowed_v11_q = q_scan
                                first_swallowed_v11_q_lf = lf_line
                                first_swallowed_v11_q_ls = line_start
                        q_scan += 1
                if (
                    v11_closed_quotes is not None
                    and ('"' in seg or "'" in seg)
                    and (
                        (stop_after_pos is not None and trim_end > stop_after_pos)
                        or (stop_at_dedent is not None and block_stop_pos is not None)
                    )
                ):
                    q_scan = (
                        max(seg_start, stop_after_pos + 1)
                        if stop_after_pos is not None
                        else seg_start
                    )
                    while q_scan < trim_end:
                        if text[q_scan] in ('"', "'"):
                            v11_closed_quotes.add(q_scan)
                        q_scan += 1
            if stopped_inline or i >= n:
                break

            # Line break inside BLOCK_PLAIN: skip blank lines and inspect next non-blank line
            break_lf = lf_line
            if text[i] == "\n":
                i += 1
                lf_line += 1
            else:
                i, lf_line = _advance_yaml_linebreak(text, i, lf_line)
            line_start = i
            continued = False
            while i < n:
                sp = i
                while sp < n and text[sp] == " ":
                    sp += 1
                sp_indent = sp - line_start
                ws = sp
                while ws < n and text[ws] in (" ", "\t"):
                    ws += 1
                has_tab = ws > sp
                if ws >= n:
                    i = n
                    break
                nxt_ch = text[ws]
                if nxt_ch == "\n":
                    i = ws + 1
                    lf_line += 1
                    line_start = i
                    continue
                if nxt_ch in _YAML_LINE_BREAKS:
                    i, lf_line = _advance_yaml_linebreak(text, ws, lf_line)
                    line_start = i
                    continue
                if nxt_ch == "#":
                    i = ws
                    break
                if sp_indent == 0 and not has_tab and (nxt_ch == "-" or nxt_ch == ".") and _is_doc_marker_at(text, ws, n):
                    i = ws
                    break
                if sp_indent > plain_parent_indent or (
                    plain_parent_indent >= 0 and sp_indent == plain_parent_indent and has_tab
                ):
                    # Genuine BLOCK_PLAIN continuation line!
                    append_ch("\n")
                    out_lines.append(break_lf)
                    line_key_col = None
                    i = ws
                    continued = True
                    break
                if is_outer and amp_colon_parent_indent is not None and (
                    sp_indent > amp_colon_parent_indent
                    or (amp_colon_parent_indent >= 0 and sp_indent == amp_colon_parent_indent and has_tab)
                ):
                    is_v11_sibling = False
                    if sp_indent == plain_parent_indent:
                        m_eol = eol_search(text, ws)
                        line_end = n if m_eol is None else m_eol.start()
                        if (
                            not has_tab
                            and nxt_ch == "?"
                            and (ws + 1 == line_end or text[ws + 1] in (" ", "\t"))
                        ):
                            if ws >= qmark_dual_until:
                                (
                                    v11_norm,
                                    v11_lines,
                                    v11_end,
                                    v11_end_lf,
                                    v11_invalid_v12,
                                    inner_amp_non_quote_until,
                                    inner_blk_amp_non_block_until,
                                    inner_flow_until,
                                    inner_dq_post_dedent_until,
                                ) = _normalize_yaml_workflow_stdlib_core(
                                    text,
                                    start_pos=line_start,
                                    start_lf_line=lf_line,
                                    stop_at_dedent=amp_colon_parent_indent,
                                    no_close_until=inner_no_close_until,
                                    amp_non_quote_until=inner_amp_non_quote_until,
                                    blk_amp_non_block_until=inner_blk_amp_non_block_until,
                                    flow_until=inner_flow_until,
                                    dq_post_dedent_until=inner_dq_post_dedent_until,
                                    v11_closed_quotes=inner_v11_closed_quotes,
                                    v11_quoted_spans=inner_v11_quoted_spans,
                                    post_dedent_flow_revisited=inner_post_dedent_flow_revisited,
                                )
                                qmark_dual_until = max(qmark_dual_until, v11_end)
                                if v11_norm:
                                    deferred_v11_chunks.append((v11_norm, v11_lines))
                                if v11_invalid_v12:
                                    i = v11_end
                                    lf_line = v11_end_lf
                                    line_start = v11_end
                                    at_line_indent = True
                                    break
                        else:
                            is_v11_sibling = _is_yaml11_mapping_sibling_line(text, ws, line_end)
                    if not is_v11_sibling:
                        append_ch("\n")
                        out_lines.append(break_lf)
                        line_key_col = None
                        i = ws
                        continued = True
                        break
                # Dedented: terminate BLOCK_PLAIN and leave i at line_start for EXPECT_TOKEN
                at_line_indent = True
                break
            if not continued:
                break

        if first_swallowed_v11_q >= 0:
            if line_start != last_flush_ls:
                m_sw_eol = eol_search(text, i)
                last_flush_ls = line_start
                last_flush_eol = n if m_sw_eol is None else m_sw_eol.start()
            sw_stop = last_flush_eol
            if terminated_by_colon and line_key_col is None and sw_stop < n:
                sw_next = sw_stop
                sw_props = 0
                while sw_next < n:
                    sc = text[sw_next]
                    if sc in (" ", "\t"):
                        sw_next += 1
                        continue
                    if sc in _YAML_LINE_BREAKS:
                        sw_next, _ = _advance_yaml_linebreak(text, sw_next, 1)
                        continue
                    if sc == "#":
                        m_c = eol_search(text, sw_next + 1)
                        sw_next = n if m_c is None else m_c.start()
                        continue
                    if sw_props < 2 and sc in ("&", "!"):
                        sw_props += 1
                        if sc == "!" and sw_next + 1 < n and text[sw_next + 1] == "<":
                            sw_next += 2
                            while sw_next < n and text[sw_next] != ">" and text[sw_next] not in _YAML_LINE_BREAKS:
                                sw_next += 1
                            if sw_next < n and text[sw_next] == ">":
                                sw_next += 1
                        else:
                            sw_next += 1
                            while sw_next < n and text[sw_next] not in _YAML_NODE_PROP_STOPS:
                                sw_next += 1
                        continue
                    break
                sw_stop = sw_next
            sw_stop = _extend_stop_past_trailing_colon(first_swallowed_v11_q, sw_stop)
            if sw_stop > shadow_line_scanned_until:
                shadow_line_scanned_until = sw_stop
                sh_norm, sh_lines = _run_v11_shadow(
                    first_swallowed_v11_q, first_swallowed_v11_q_lf, sw_stop, first_swallowed_v11_q_ls
                )
                if sh_norm:
                    deferred_v11_chunks.append((sh_norm, sh_lines))

        if deferred_v11_chunks:
            for v11_norm, v11_lines in deferred_v11_chunks:
                if out_chars:
                    sep_ln = v11_lines[0]
                    append_ch(_YAML_TOKEN_SEP)
                    extend_ln([sep_ln, sep_ln, sep_ln])
                append_ch(v11_norm)
                extend_ln(v11_lines)

        block_val_on_line = False
        prev_was_json_like = False
        at_doc_start = False
        amp_colon_parent_indent = None
        if stop_after_pos is not None and i > stop_after_pos:
            dq_post_dedent_until = max(dq_post_dedent_until, i)
        if not terminated_by_colon:
            pending_parent_indent = None
            pending_amp_block_col = None
            line_key_col = None

    if stop_at_dedent is not None and block_stop_pos is not None:
        if flow_depth > 0:
            flow_until = max(flow_until, i)
        else:
            dq_post_dedent_until = max(dq_post_dedent_until, i)
    if stop_after_pos is not None and flow_depth > 0 and i > stop_after_pos:
        flow_until = max(flow_until, i)
    if block_stop_pos is not None:
        ret_end = block_stop_pos
        ret_lf = block_stop_lf
    elif stop_after_pos is not None:
        ret_end = i
        ret_lf = lf_line
    else:
        ret_end = n
        ret_lf = lf_line
    return (
        "".join(out_chars),
        out_lines,
        ret_end,
        ret_lf,
        invalid_v12,
        amp_non_quote_until,
        blk_amp_non_block_until,
        flow_until,
        dq_post_dedent_until,
    )


def _normalize_yaml_workflow_stdlib(text: str) -> tuple[str, list[int]]:
    """Spec-faithful, strictly O(N), zero-dependency YAML 1.2 lexical scanner.

    Implements the 6 mutually exclusive YAML 1.2 lexical modes:
    - EXPECT_TOKEN (indicators, properties &anchor/*alias/!tag, directives, comments)
    - DOUBLE_QUOTED ("...", O(N)-memoized closer validation, full YAML 1.2 escapes)
    - SINGLE_QUOTED ('...', O(N)-memoized closer validation, '' unescaping)
    - BLOCK_SCALAR (| / >, only when flow_depth == 0 in EXPECT_TOKEN, literal body)
    - BLOCK_PLAIN (flow_depth == 0 plain scalar with exact YAML 1.2 parent-indent continuation)
    - FLOW_PLAIN (flow_depth > 0 plain scalar terminated only by flow indicators/:/#/doc-markers)

    Emits decoded scalar tokens separated by ``"\\n\\x01\\n"`` with exact 1-based
    git LF line tracking (identical contract to Layer 1 CSafeLoader).
    """
    text = text.removeprefix("\ufeff")
    norm, norm_lines, _, _, _, _, _, _, _ = _normalize_yaml_workflow_stdlib_core(text)
    return norm, norm_lines


def _normalize_yaml_workflow_csafeloader(text: str) -> tuple[str, list[int]] | None:
    """Primary Layer 1 YAML normalizer using optional LibYAML ``CSafeLoader``.

    Validates YAML 1.1 parser grammar via ``yaml.parse()`` (C-speed event stream
    without alias expansion) and extracts ``ScalarToken`` marks via ``yaml.scan()``
    (which start strictly at the scalar token itself, never at preceding
    ``&anchor``/``!!tag`` properties or intervening comments). Returns ``None``
    if ``CSafeLoader`` is unavailable or parsing/scanning fails or exceeds the
    event/token budget so ``_normalize_yaml_workflow`` falls back cleanly to the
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
        event_count = 0
        tok_count = 0
        try:
            for _ in yaml_mod.parse(src, Loader=csafe_loader):
                event_count += 1
                if event_count > _YAML_MAX_PARSE_EVENTS:
                    return None
            prev_tok: Any = None
            for tok in yaml_mod.scan(src, Loader=csafe_loader):
                tok_count += 1
                if tok_count > _YAML_MAX_PARSE_EVENTS:
                    return None
                if (
                    isinstance(prev_tok, yaml_mod.AnchorToken)
                    and prev_tok.end_mark.index == tok.start_mark.index
                    and isinstance(tok, (yaml_mod.ScalarToken, yaml_mod.KeyToken, yaml_mod.ValueToken))
                ):
                    return None
                if isinstance(tok, yaml_mod.ScalarToken):
                    scalars.append(tok)
                prev_tok = tok
        except (yaml_mod.YAMLError, RecursionError, MemoryError):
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
