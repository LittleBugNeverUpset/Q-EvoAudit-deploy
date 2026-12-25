"""Deterministic, evidence-bound repairs for crypto fact fields.

This layer is deliberately separate from the synthesis prompt and from the
S0 tool loop.  It only consumes the final result, the ticket, evidence units
and the pinned repository source.  Every repair records an audit entry;
ambiguous or runtime-selected values are left untouched.

The public entry points are:

* :func:`apply_crypto_fix` -- repair the four crypto fact fields on a result
  dictionary and attach ``crypto_fix_audit``.
* :func:`finalize_result_with_crypto_fix` -- apply the repairs and recompute
  the final usage/status decision against the repaired fact.  The S0 CLI and
  the offline projection scripts both call this function so the runtime and
  offline paths cannot drift.
"""

from __future__ import annotations

import ast
import copy
import io
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


CRYPTO_FIX_RULES_VERSION_V1 = "w5-crypto-fix-v1"
CRYPTO_FIX_RULES_VERSION_V2 = "w5-crypto-fix-v2"
CRYPTO_FIX_RULES_VERSION_V3 = "w5-crypto-fix-v3"
CRYPTO_FIX_RULES_VERSION_V3_1 = "w5-crypto-fix-v3.1"
CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1 = "w5-pqc-name-fix-v1"
CRYPTO_FIX_RULES_VERSION = CRYPTO_FIX_RULES_VERSION_V1
SUPPORTED_CRYPTO_FIX_RULES_VERSIONS = {
    CRYPTO_FIX_RULES_VERSION_V1,
    CRYPTO_FIX_RULES_VERSION_V2,
    CRYPTO_FIX_RULES_VERSION_V3,
    CRYPTO_FIX_RULES_VERSION_V3_1,
    CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1,
}
CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")


@dataclass(frozen=True)
class _StaticLiteralBytes:
    """A statically known str/bytes literal, optionally repeated by an int."""

    base: bytes
    repeat: int = 1

    @property
    def byte_count(self) -> int:
        return len(self.base) * self.repeat

    @property
    def bit_count(self) -> int:
        return self.byte_count * 8

    @property
    def identity(self) -> tuple[bytes, int]:
        return self.base, self.repeat


@dataclass(frozen=True)
class _HmacLiteralKeySize:
    """One uniquely resolved static HMAC key size and its source location."""

    bits: int
    byte_count: int
    line: int
    raw: str
    source_kind: str
    rule: str
    reason: str

_PLACEHOLDER_VALUES = {
    "curve", "mode", "key", "key_size", "keysize", "algorithm",
    "primitive", "todo", "tbd", "unknown", "n/a", "na", "none",
    "null", "digest", "generate", "symmetric", "encoding", "-",
}
_HASH_ALGORITHMS = {
    "md5": "MD5", "sha-1": "SHA-1", "sha1": "SHA-1",
    "sha-256": "SHA-256", "sha256": "SHA-256",
    "sha-384": "SHA-384", "sha384": "SHA-384",
    "sha-512": "SHA-512", "sha512": "SHA-512",
    "sha-3": "SHA-3", "sha3": "SHA-3",
}
_HASH_PRIMITIVES = set(_HASH_ALGORITHMS.values())
_PQC_MODES: dict[str, tuple[tuple[str, ...], str]] = {
    "ML-DSA": ((r"ML[-_ ]?DSA[-_ ]?(44|65|87)", r"MLDSA(44|65|87)"), "ML-DSA-"),
    "ML-KEM": ((r"ML[-_ ]?KEM[-_ ]?(512|768|1024)", r"MLKEM(512|768|1024)"), "ML-KEM-"),
    "SLH-DSA": ((r"SLH[-_ ]?DSA[-_ ]?(128|192|256)", r"SLHDSA(128|192|256)"), "SLH-DSA-"),
}
_JAVA_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|static|final|abstract|synchronized|"
    r"native|default|strictfp)\s+)*"
    r"(?!if\b|for\b|while\b|switch\b|catch\b|return\b|new\b)"
    r"(?:<[^>]+>\s*)?[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\("
)
_PY_METHOD_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return False
    compact = re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")
    return compact in _PLACEHOLDER_VALUES or str(value).strip().lower() in _PLACEHOLDER_VALUES


def _canonical_pqc_modes(primitive: str, text: str) -> list[str]:
    spec = _PQC_MODES.get(primitive)
    if spec is None or not text:
        return []
    patterns, prefix = spec
    found: set[str] = set()
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.I):
            found.add(prefix + match.group(1))
    return sorted(found)


def _source_lines(repo_root: str | Path | None, file_rel: str) -> list[str]:
    if repo_root is None or not file_rel:
        return []
    path = Path(repo_root) / file_rel
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _brace_delta(line: str) -> int:
    """Count braces outside string/char literals and line comments."""
    depth = 0
    quote: str | None = None
    escaped = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        else:
            if ch in {'"', "'"}:
                quote = ch
            elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                break
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        i += 1
    return depth


def _method_blocks(lines: list[str]) -> list[dict[str, Any]]:
    """Return lightweight method spans for the current Java/Python source."""
    blocks: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        java_match = _JAVA_METHOD_RE.match(line)
        py_match = _PY_METHOD_RE.match(line)
        if py_match:
            name = py_match.group(1)
            indent = len(line) - len(line.lstrip())
            end = len(lines) - 1
            for j in range(i + 1, len(lines)):
                text = lines[j]
                if not text.strip() or text.lstrip().startswith("#"):
                    continue
                if len(text) - len(text.lstrip()) <= indent:
                    end = j - 1
                    break
            blocks.append({"name": name, "start": i, "end": max(i, end), "kind": "python"})
            i += 1
            continue
        if not java_match:
            i += 1
            continue
        open_index = None
        for j in range(i, min(len(lines), i + 5)):
            if "{" in lines[j]:
                open_index = j
                break
        if open_index is None:
            i += 1
            continue
        depth = 0
        end = None
        for j in range(open_index, len(lines)):
            depth += _brace_delta(lines[j])
            if depth <= 0 and j >= open_index:
                end = j
                break
        if end is None:
            i += 1
            continue
        blocks.append({"name": java_match.group(1), "start": i, "end": end, "kind": "java"})
        i = end + 1
    return blocks


def _method_block_at(lines: list[str], line_index: int) -> dict[str, Any] | None:
    if not lines or line_index < 0 or line_index >= len(lines):
        return None
    # Scan backwards first so large files stay cheap for single-ticket repair.
    for start in range(line_index, max(-1, line_index - 320), -1):
        line = lines[start]
        py_match = _PY_METHOD_RE.match(line)
        if py_match:
            indent = len(line) - len(line.lstrip())
            end = len(lines) - 1
            for j in range(start + 1, len(lines)):
                text = lines[j]
                if not text.strip() or text.lstrip().startswith("#"):
                    continue
                if len(text) - len(text.lstrip()) <= indent:
                    end = j - 1
                    break
            if start <= line_index <= end:
                return {"name": py_match.group(1), "start": start, "end": end, "kind": "python"}
            break
        java_match = _JAVA_METHOD_RE.match(line)
        if not java_match:
            continue
        open_index = None
        for j in range(start, min(len(lines), start + 5)):
            if "{" in lines[j]:
                open_index = j
                break
        if open_index is None or open_index > line_index:
            continue
        depth = 0
        end = None
        for j in range(open_index, len(lines)):
            depth += _brace_delta(lines[j])
            if depth <= 0 and j >= open_index:
                end = j
                break
        if end is not None and start <= line_index <= end:
            return {"name": java_match.group(1), "start": start, "end": end, "kind": "java"}
    return None


def _declared_parent_types(lines: list[str]) -> list[str]:
    joined = "\n".join(lines[:240])
    names: list[str] = []
    match = re.search(r"\bclass\s+[A-Za-z_]\w*(?:\s*<[^>{]+>)?([^{;]*)\{", joined, re.S)
    if match:
        header = re.sub(r"<[^>]+>", "", match.group(1))
        for keyword in ("extends", "implements"):
            part = re.search(rf"\b{keyword}\s+(.+?)(?=\b(?:extends|implements)\b|$)", header, re.S)
            if not part:
                continue
            for item in part.group(1).split(","):
                ident = re.search(r"\b([A-Za-z_]\w*)", item)
                if ident and ident.group(1) not in names:
                    names.append(ident.group(1))
    py_match = re.search(r"^\s*class\s+[A-Za-z_]\w*\s*\(([^)]*)\)\s*:", joined, re.M)
    if py_match:
        for item in py_match.group(1).split(","):
            ident = re.search(r"\b([A-Za-z_]\w*)", item)
            if ident and ident.group(1) not in names:
                names.append(ident.group(1))
    return names


def _class_source_lines(repo_root: str | Path | None, file_rel: str,
                        max_depth: int = 2) -> list[tuple[str, list[str]]]:
    """Load the ticket file plus directly implemented/extended local types."""
    if repo_root is None or not file_rel:
        return []
    root = Path(repo_root).resolve()
    current = (root / file_rel).resolve()
    if not current.is_file():
        return []
    out: list[tuple[str, list[str]]] = []
    seen: set[Path] = set()
    queue: list[tuple[Path, int]] = [(current, 0)]
    while queue and len(out) < 8:
        path, depth = queue.pop(0)
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        out.append((rel, lines))
        if depth >= max_depth:
            continue
        for name in _declared_parent_types(lines):
            for suffix in (".java", ".py"):
                candidate = (path.parent / f"{name}{suffix}").resolve()
                if candidate not in seen and candidate.is_file():
                    try:
                        candidate.relative_to(root)
                    except ValueError:
                        continue
                    queue.append((candidate, depth + 1))
                    break
    return out


def _add_evidence(
    row: dict[str, Any],
    *,
    file_path: str,
    line: int,
    raw_code: str,
    supports: list[str],
    summary: str,
) -> str:
    evidence = row.setdefault("evidence", [])
    for unit in evidence:
        if (str(_get(unit, "kind", "") or "") == "knowledge"
                or str(_get(unit, "source_tool", "") or "") not in {
                    "preview", "inspect_code_window", "crypto_fix"}):
            continue
        if (str(_get(unit, "file_path", "") or "") == file_path
                and int(_get(unit, "start_line", 0) or 0) <= line
                <= int(_get(unit, "end_line", 0) or 0)):
            eid = str(_get(unit, "evidence_id", "") or "")
            if eid:
                raw_supports = _get(unit, "supports", None)
                if isinstance(raw_supports, list) and supports:
                    for field_name in supports:
                        if field_name not in raw_supports:
                            raw_supports.append(field_name)
                return eid
    used = {str(_get(unit, "evidence_id", "") or "") for unit in evidence}
    n = 1
    while f"ev_crypto_fix_{n}" in used:
        n += 1
    eid = f"ev_crypto_fix_{n}"
    evidence.append({
        "evidence_id": eid,
        "kind": "local",
        "summary": summary[:240],
        "file_path": file_path,
        "start_line": line,
        "end_line": line,
        "raw_code": raw_code[:4000],
        "source_tool": "crypto_fix",
        "supports": list(supports),
        "confidence": 0.9,
    })
    return eid


def _add_correction(
    corrections: list[dict[str, Any]],
    field_name: str,
    old: Any,
    new: Any,
    rule: str,
    evidence_ids: list[str],
    reason: str,
) -> None:
    corrections.append({
        "field": field_name,
        "old": old,
        "new": new,
        "rule": rule,
        "evidence_ids": list(dict.fromkeys(evidence_ids)),
        "reason": reason,
    })


def _set_field(
    fact: dict[str, Any],
    field_evidence: dict[str, list[str]],
    corrections: list[dict[str, Any]],
    field_name: str,
    new: Any,
    rule: str,
    evidence_ids: list[str],
    reason: str,
) -> None:
    old = fact.get(field_name)
    fact[field_name] = new
    if new is None:
        field_evidence.pop(field_name, None)
    elif evidence_ids:
        field_evidence[field_name] = list(dict.fromkeys(evidence_ids))
    if old != new:
        _add_correction(corrections, field_name, old, new, rule, evidence_ids, reason)


def _resolve_string_constant(
    sources: Iterable[tuple[str, list[str]]], identifier: str,
) -> tuple[str, str, int, str] | None:
    if not identifier:
        return None
    pattern = re.compile(
        rf"(?:\bString\s+)?\b{re.escape(identifier)}\s*=\s*[\"']([^\"']+)[\"']"
    )
    found: dict[str, tuple[str, str, int, str]] = {}
    for path, lines in sources:
        for line_no, text in enumerate(lines, start=1):
            match = pattern.search(text)
            if not match:
                continue
            value = match.group(1)
            found.setdefault(value, (value, path, line_no, text))
    if len(found) != 1:
        return None
    return next(iter(found.values()))


def _local_pqc_mode(
    evidence: Iterable[Any], file_rel: str, ticket_line: int, primitive: str,
) -> tuple[str, list[str]] | None:
    by_mode: dict[str, list[str]] = {}
    for unit in evidence or []:
        if str(_get(unit, "kind", "") or "") == "knowledge":
            continue
        if str(_get(unit, "source_tool", "") or "") not in {
                "preview", "inspect_code_window"}:
            continue
        if str(_get(unit, "file_path", "") or "") != file_rel:
            continue
        try:
            start = int(_get(unit, "start_line", 0) or 0)
            end = int(_get(unit, "end_line", 0) or 0)
        except (TypeError, ValueError):
            start, end = 0, 0
        if start and end and not (start <= ticket_line <= end):
            continue
        eid = str(_get(unit, "evidence_id", "") or "")
        if not eid:
            continue
        raw = str(_get(unit, "raw_code", "") or "")
        for mode in _canonical_pqc_modes(primitive, raw):
            by_mode.setdefault(mode, [])
            if eid not in by_mode[mode]:
                by_mode[mode].append(eid)
    if len(by_mode) != 1:
        return None
    mode, ids = next(iter(by_mode.items()))
    return mode, ids


_EXCEPTION_CONTEXT_RE = re.compile(
    r"(?:pytest\s*\.\s*raises|assertRaises|assertRaisesRegex|\bmatch\s*=|\braise\s+|\bthrow\s+new|"
    r"RuntimeError|ValueError|NotImplementedError|IllegalArgumentException|Exception|Error\s*\()",
    re.I,
)
_ERROR_MESSAGE_RE = re.compile(
    r"\b(?:not implemented|failed|failure|error|exception|unavailable|unsupported|must be)\b",
    re.I,
)
_QUOTED_STRING_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
)


def _merge_line_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    ordered = sorted((max(1, int(start)), int(end)) for start, end in ranges if int(end) >= 1)
    merged: list[list[int]] = []
    for start, end in ordered:
        if not merged or start > merged[-1][1] + 1:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)
    return [(start, end) for start, end in merged]


def _evidence_line_ranges(
    evidence: Iterable[Any], file_rel: str, ticket_line: int,
) -> tuple[list[tuple[int, int]], list[str]]:
    ranges: list[tuple[int, int]] = []
    ids: list[str] = []
    for unit in evidence or []:
        if str(_get(unit, "kind", "") or "") == "knowledge":
            continue
        if str(_get(unit, "source_tool", "") or "") not in {
                "preview", "inspect_code_window"}:
            continue
        if str(_get(unit, "file_path", "") or "") != file_rel:
            continue
        try:
            start = int(_get(unit, "start_line", 0) or 0)
            end = int(_get(unit, "end_line", 0) or 0)
        except (TypeError, ValueError):
            start, end = 0, 0
        if start and end and not (start <= ticket_line <= end):
            continue
        if not start or not end:
            start, end = max(1, ticket_line - 25), ticket_line + 25
        ranges.append((start, end))
        eid = str(_get(unit, "evidence_id", "") or "")
        if eid and eid not in ids:
            ids.append(eid)
    return _merge_line_ranges(ranges), ids


def _decorate_pqc_constant(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "ignore")
    return str(value)


def _ast_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_docstring_node(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    if not isinstance(parent, ast.Expr):
        return False
    grand = parents.get(parent)
    if not isinstance(grand, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return False
    return bool(getattr(grand, "body", None)) and grand.body[0] is parent


def _is_excluded_python_string(
    node: ast.Constant, parents: dict[ast.AST, ast.AST], source_lines: list[str],
) -> bool:
    if _is_docstring_node(node, parents):
        return False
    value = _decorate_pqc_constant(node.value)
    if _ERROR_MESSAGE_RE.search(value):
        return True
    line_no = getattr(node, "lineno", 0) or 0
    if 1 <= line_no <= len(source_lines) and _EXCEPTION_CONTEXT_RE.search(source_lines[line_no - 1]):
        return True
    current: ast.AST | None = node
    while current is not None:
        current = parents.get(current)
        if isinstance(current, ast.Raise):
            return True
        if isinstance(current, ast.Assert):
            return True
        if isinstance(current, ast.Call):
            name = _ast_call_name(current.func)
            if re.search(r"raises|assertRaises|Exception|Error", name, re.I):
                return True
            for keyword in current.keywords:
                if keyword.value is node and keyword.arg in {"match", "msg", "message"}:
                    return True
    return False


def _python_pqc_modes(
    source_lines: list[str], ranges: list[tuple[int, int]], primitive: str,
) -> tuple[list[str], list[str]] | None:
    text = "\n".join(source_lines)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node

    def in_ranges(node: ast.AST) -> bool:
        start = getattr(node, "lineno", None)
        if start is None:
            return False
        end = getattr(node, "end_lineno", start) or start
        return any(start <= hi and end >= lo for lo, hi in ranges)

    valid_parts: list[str] = []
    excluded_parts: list[str] = []
    for node in ast.walk(tree):
        if not in_ranges(node):
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            valid_parts.append(node.name)
            docstring = ast.get_docstring(node, clean=False)
            if docstring:
                valid_parts.append(docstring)
        elif isinstance(node, ast.Name):
            valid_parts.append(node.id)
        elif isinstance(node, ast.Attribute):
            valid_parts.append(node.attr)
        elif isinstance(node, ast.arg):
            valid_parts.append(node.arg)
        elif isinstance(node, ast.alias):
            valid_parts.append(node.name)
        elif isinstance(node, ast.keyword) and node.arg:
            valid_parts.append(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            if _is_docstring_node(node, parents):
                continue
            value = _decorate_pqc_constant(node.value)
            if _is_excluded_python_string(node, parents, source_lines):
                excluded_parts.append(value)
            else:
                valid_parts.append(value)
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT and any(
                    lo <= token.start[0] <= hi for lo, hi in ranges):
                valid_parts.append(token.string)
    except (tokenize.TokenError, IndentationError):
        pass
    return (
        _canonical_pqc_modes(primitive, "\n".join(valid_parts)),
        _canonical_pqc_modes(primitive, "\n".join(excluded_parts)),
    )


def _fallback_pqc_modes(
    lines: Iterable[str], primitive: str,
) -> tuple[list[str], list[str]]:
    valid_parts: list[str] = []
    excluded_parts: list[str] = []
    for raw_line in lines:
        line = re.sub(r"^\s*\d+\s*\|\s?", "", str(raw_line))
        if _EXCEPTION_CONTEXT_RE.search(line):
            excluded_parts.extend(match.group(0) for match in _QUOTED_STRING_RE.finditer(line))
            valid_parts.append(_QUOTED_STRING_RE.sub("", line))
        else:
            valid_parts.append(line)
    return (
        _canonical_pqc_modes(primitive, "\n".join(valid_parts)),
        _canonical_pqc_modes(primitive, "\n".join(excluded_parts)),
    )


def _local_pqc_modes_v2(
    evidence: Iterable[Any], source: list[str], file_rel: str, ticket_line: int,
    primitive: str,
) -> tuple[list[str], list[str], list[str]]:
    ranges, ids = _evidence_line_ranges(evidence, file_rel, ticket_line)
    if not ranges or not ids:
        return [], [], []
    if source:
        clipped = [(max(1, lo), min(len(source), hi)) for lo, hi in ranges
                   if min(len(source), hi) >= max(1, lo)]
        if not clipped:
            return [], [], []
        parsed = (_python_pqc_modes(source, clipped, primitive)
                  if file_rel.endswith(".py") else None)
        if parsed is not None:
            valid_modes, excluded_modes = parsed
        else:
            lines: list[str] = []
            for lo, hi in clipped:
                lines.extend(source[lo - 1:hi])
            valid_modes, excluded_modes = _fallback_pqc_modes(lines, primitive)
    else:
        raw_lines: list[str] = []
        for unit in evidence or []:
            if str(_get(unit, "file_path", "") or "") != file_rel:
                continue
            if str(_get(unit, "source_tool", "") or "") not in {
                    "preview", "inspect_code_window"}:
                continue
            try:
                start = int(_get(unit, "start_line", 0) or 0)
                end = int(_get(unit, "end_line", 0) or 0)
            except (TypeError, ValueError):
                start, end = 0, 0
            if start and end and not (start <= ticket_line <= end):
                continue
            raw_lines.extend(str(_get(unit, "raw_code", "") or "").splitlines())
        valid_modes, excluded_modes = _fallback_pqc_modes(raw_lines, primitive)
    return valid_modes, excluded_modes, ids


def _single_canonical_pqc_mode(primitive: str, value: Any) -> str:
    matches = _canonical_pqc_modes(primitive, str(value or ""))
    return matches[0] if len(matches) == 1 else str(value or "")


_HYBRID_COMPOSITE_RE = re.compile(
    r"^\s*ML[-_ ]?DSA[-_ ]?(44|65|87)[-_ ]*(Ed25519|Ed448)"
    r"(?:[-_ ]*(SHA[-_ ]?(?:512|384|256)|SHAKE[-_ ]?(?:128|256)))?\s*$",
    re.I,
)
_SLH_DSA_PARAM_RE = re.compile(
    r"SLH[-_ ]?DSA[-_ ]?(SHA2|SHAKE)[-_ ]?(128|192|256)[-_ ]?([sSfF])"
    r"(?![A-Za-z0-9])",
    re.I,
)
_XWING_MLKEM_REF_RE = re.compile(
    r"\bMLKEMParameters\s*\.\s*ml_kem_(512|768|1024)\b")
_STRING_LITERAL_RE = re.compile(
    r'"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\'\\]*(?:\\.[^\'\\]*)*)\'')
_IDENTIFIER_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


def _hybrid_composite_canonical(text: Any) -> str | None:
    match = _HYBRID_COMPOSITE_RE.fullmatch(str(text or ""))
    if match is None:
        return None
    size = match.group(1)
    signature = "Ed25519" if match.group(2).lower() == "ed25519" else "Ed448"
    tail = match.group(3)
    if tail:
        suffix = re.sub(r"[-_ ]+", "", tail.upper())
        return f"MLDSA{size}-{signature}-{suffix}"
    return f"MLDSA{size}-{signature}"


def _slh_dsa_canonical_modes(text: Any) -> list[str]:
    modes: list[str] = []
    for match in _SLH_DSA_PARAM_RE.finditer(str(text or "")):
        mode = (f"SLH-DSA-{match.group(1).upper()}-"
                f"{match.group(2)}{match.group(3).lower()}")
        if mode not in modes:
            modes.append(mode)
    return modes


def _line_string_literals(text: str) -> list[str]:
    return [
        (match.group(1) if match.group(1) is not None else match.group(2))
        for match in _STRING_LITERAL_RE.finditer(text or "")
    ]


def _resolved_constant_candidates(
    source_at_line: str, class_sources: Iterable[tuple[str, list[str]]],
) -> list[tuple[str, str, int, str]]:
    found: list[tuple[str, str, int, str]] = []
    seen: set[str] = set()
    for identifier in _IDENTIFIER_RE.findall(source_at_line or ""):
        if identifier in seen:
            continue
        seen.add(identifier)
        resolved = _resolve_string_constant(class_sources, identifier)
        if resolved is not None:
            found.append(resolved)
    return found


def _hybrid_composite_source_mode(
    source_at_line: str, class_sources: Iterable[tuple[str, list[str]]],
    file_rel: str, ticket_line: int,
) -> tuple[str, str, int, str] | None:
    candidates: dict[str, tuple[str, int, str]] = {}
    for literal in _line_string_literals(source_at_line):
        mode = _hybrid_composite_canonical(literal)
        if mode:
            candidates.setdefault(mode, (file_rel, ticket_line, source_at_line))
    for value, path, line_no, raw in _resolved_constant_candidates(
            source_at_line, class_sources):
        mode = _hybrid_composite_canonical(value)
        if mode:
            candidates.setdefault(mode, (path, line_no, raw))
    if len(candidates) != 1:
        return None
    mode, (path, line_no, raw) = next(iter(candidates.items()))
    return mode, path, line_no, raw


def _slh_dsa_source_mode(
    source_at_line: str, class_sources: Iterable[tuple[str, list[str]]],
    file_rel: str, ticket_line: int,
) -> tuple[str, str, int, str] | None:
    candidates: dict[str, tuple[str, int, str]] = {}
    for literal in _line_string_literals(source_at_line):
        for mode in _slh_dsa_canonical_modes(literal):
            candidates.setdefault(mode, (file_rel, ticket_line, source_at_line))
    for value, path, line_no, raw in _resolved_constant_candidates(
            source_at_line, class_sources):
        for mode in _slh_dsa_canonical_modes(value):
            candidates.setdefault(mode, (path, line_no, raw))
    if len(candidates) != 1:
        return None
    mode, (path, line_no, raw) = next(iter(candidates.items()))
    return mode, path, line_no, raw


def _xwing_mlkem_source_mode(
    repo_root: str | Path | None, file_rel: str, source_at_line: str,
) -> tuple[str, str, int, str] | None:
    if repo_root is None or not file_rel:
        return None
    if not re.search(r"\bMLKEM(?:Generator|Extractor)\b", source_at_line or ""):
        return None
    root = Path(repo_root).resolve()
    path = (root / file_rel).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        return None
    if not path.is_file() or not path.stem.startswith("XWing"):
        return None
    candidates: dict[str, tuple[str, int, str]] = {}
    for sibling in sorted(path.parent.glob("XWing*.java")):
        try:
            rel = sibling.resolve().relative_to(root).as_posix()
        except ValueError:
            continue
        lines = sibling.read_text(encoding="utf-8", errors="replace").splitlines()
        for line_no, text in enumerate(lines, start=1):
            stripped = text.lstrip()
            if stripped.startswith(("//", "*", "/*")):
                continue
            for match in _XWING_MLKEM_REF_RE.finditer(text):
                mode = f"ML-KEM-{match.group(1)}"
                candidates.setdefault(mode, (rel, line_no, text))
    if len(candidates) != 1:
        return None
    mode, (rel, line_no, raw) = next(iter(candidates.items()))
    return mode, rel, line_no, raw


_EC_CURVE_ALIASES = {
    "P256": "P-256", "P-256": "P-256", "NIST256P": "P-256", "NISTP256": "P-256",
    "SECP256R1": "P-256", "PRIME256V1": "P-256",
    "P384": "P-384", "P-384": "P-384", "NIST384P": "P-384", "NISTP384": "P-384",
    "SECP384R1": "P-384",
    "P521": "P-521", "P-521": "P-521", "NIST521P": "P-521", "NISTP521": "P-521",
    "SECP521R1": "P-521",
    "SECP256K1": "secp256k1",
}
_EC_EXPLICIT_CURVE_RE = re.compile(
    r"(?:"
    r"SigningKey\s*\.\s*generate\s*\(\s*(?:curve\s*=\s*)?"
    r"(NIST(?:192|224|256|384|521)p|BRAINPOOLP\d+r1|SECP(?:\d+K1|\d+R1)|P-?(?:256|384|521)|Ed25519|Ed448)"
    r"|generate_private_key\s*\(\s*(?:curve\s*=\s*)?(?:ec\s*\.\s*)?"
    r"(SECP(?:256|384|521)R1)\s*\(\s*\)"
    r")",
    re.I,
)
_EC_DYNAMIC_CURVE_RE = re.compile(
    r"(?:SigningKey\s*\.\s*generate|generate_private_key)\s*\(\s*"
    r"(?:curve\s*=\s*)?(?:self\.curve|vk\.curve|[A-Za-z_]\w*\.curve|curve)\b",
    re.I,
)


def _canonical_ec_curve(token: str) -> str:
    return _EC_CURVE_ALIASES.get(token.strip().upper(), token.strip())


def _ec_callsite(source_at_line: str) -> tuple[str, str | None] | None:
    explicit = _EC_EXPLICIT_CURVE_RE.search(source_at_line)
    if explicit:
        token = explicit.group(1) or explicit.group(2) or ""
        return "explicit", token
    if _EC_DYNAMIC_CURVE_RE.search(source_at_line):
        return "dynamic", None
    return None


# v3.1: the v2/v3 callsite regex only recognizes a subset of curve spellings at
# the exact ticket line (generate_private_key only for SECP*R1).  Many tickets
# bind the curve to a same-function or module-level constructor expression and
# pass the variable positionally.  These AST rules resolve exactly that, in
# the same shape as the HMAC v3 literal rules: single unambiguous binding,
# fail-closed on parameters, rebinding, branches, and dynamic values.
_EC_CURVE_TOKEN_RE = re.compile(
    r"(?:SECP\d{3}K1|SECP\d{3}R1|BRAINPOOLP\d{3}R1|NIST(?:192|224|256|384|521)p)\Z",
    re.I,
)


def _ec_curve_token_from_expr(node: ast.AST | None) -> str | None:
    """Return the curve token for a zero-arg constructor or bare name/attr."""
    if node is None:
        return None
    if isinstance(node, ast.Call):
        if node.args or node.keywords:
            return None
        name = _ast_dotted_name(node.func)
    elif isinstance(node, (ast.Name, ast.Attribute)):
        name = _ast_dotted_name(node)
    else:
        return None
    if not name:
        return None
    last = name.split(".")[-1]
    return last if _EC_CURVE_TOKEN_RE.match(last) else None


def _ec_curve_scope_binding(
    scope: ast.AST,
    name: str,
    ticket_line: int,
    source: list[str],
    kind: str,
) -> tuple[str, str, int, str] | str | None:
    """Resolve one name's binding within a single scope.

    Returns a ``(canonical, kind, line, raw)`` tuple when the scope contains
    exactly one assignment to ``name`` and that value is a curve constructor
    token; ``"shadowed"`` when the scope binds ``name`` in any other way
    (multiple stores, non-token values, imports, nested defs) so module
    fallback must not apply; ``None`` when the scope does not bind ``name``.
    """
    for node in _same_scope_nodes(scope):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) == name:
                    return "shadowed"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return "shadowed"
    store_lines = [
        int(node.lineno) for node in _same_scope_nodes(scope)
        if isinstance(node, ast.Name) and node.id == name
        and isinstance(node.ctx, ast.Store)
    ]
    if not store_lines:
        return None
    if len(store_lines) != 1:
        return "shadowed"
    assignments: list[tuple[int, ast.AST]] = []
    for node in _same_scope_nodes(scope):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    assignments.append((int(node.lineno), node.value))
                    break
        elif (isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == name and node.value is not None):
            assignments.append((int(node.lineno), node.value))
    if len(assignments) != 1 or assignments[0][0] != store_lines[0]:
        return "shadowed"
    line, value = assignments[0]
    token = _ec_curve_token_from_expr(value)
    if token is None:
        return "shadowed"
    if kind == "local" and line >= ticket_line:
        return "shadowed"
    if kind == "module" and line >= ticket_line:
        return None
    return _canonical_ec_curve(token), kind, line, _source_line(source, line)


def _ec_curve_binding(
    source: list[str], ticket_line: int, ticket_call: str,
) -> tuple[str, str, int, str] | None:
    """Resolve the curve argument of a ticket EC key-generation call.

    Returns ``(canonical_curve, kind, line, raw)`` where kind is one of
    ``callsite`` (constructor written directly in the argument), ``local``
    (single unambiguous same-function assignment before the ticket line), or
    ``module`` (single unambiguous module-level assignment).  Parameter-fed,
    multiply-assigned, branch-local, attribute-path, and non-token arguments
    intentionally resolve to ``None`` so dynamic curves stay unguessed.
    """
    if not source:
        return None
    try:
        tree = ast.parse("\n".join(source))
    except (SyntaxError, ValueError):
        return None
    parents = _combined_ast_parents(tree)
    call = _find_ticket_call(tree, ticket_line, ticket_call)
    if call is None:
        return None
    func_name = _ast_dotted_name(call.func).lower()
    candidate = str(ticket_call or "").lower()
    if not (("generate_private_key" in func_name)
            or ("signingkey.generate" in func_name)
            or ("signingkey" in candidate and func_name.endswith(".generate"))):
        return None
    expr: ast.AST | None = None
    for keyword in call.keywords or []:
        if keyword.arg == "curve":
            expr = keyword.value
            break
    if expr is None and call.args:
        expr = call.args[0]
    if expr is None:
        return None
    token = _ec_curve_token_from_expr(expr)
    if token:
        line = int(getattr(expr, "lineno", ticket_line) or ticket_line)
        return _canonical_ec_curve(token), "callsite", line, _source_line(source, line)
    if not isinstance(expr, ast.Name):
        return None
    name = expr.id
    function = _enclosing_function(expr, parents)
    if function is not None and name in _function_parameter_names(function):
        return None
    scopes: list[tuple[str, ast.AST]] = []
    if function is not None:
        scopes.append(("local", function))
    scopes.append(("module", tree))
    for kind, scope in scopes:
        result = _ec_curve_scope_binding(scope, name, ticket_line, source, kind)
        if isinstance(result, tuple):
            # A module fallback is only legitimate while the enclosing
            # function never stores the name at all.
            return result
        if result == "shadowed":
            return None
    return None


def _dsa_signature_mode(source_at_line: str,
                        sources: list[tuple[str, list[str]]]) -> tuple[str, str, int, str] | None:
    match = re.search(
        r"\bSignature\s*\.\s*getInstance\s*\(\s*(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z_]\w*))",
        source_at_line,
    )
    if not match:
        return None
    literal = match.group(1) or match.group(2)
    if literal:
        if not re.search(r"\bNONEwithDSA", literal, re.I):
            return None
        return literal, "", 0, source_at_line
    identifier = match.group(3) or ""
    resolved = _resolve_string_constant(sources, identifier)
    if resolved is None or not re.search(r"\bNONEwithDSA", resolved[0], re.I):
        return None
    return resolved


def _aes_key_size_candidates(
    sources: list[tuple[str, list[str]]],
) -> dict[int, tuple[str, int, str]]:
    found: dict[int, tuple[str, int, str]] = {}
    for path, lines in sources:
        for line_no, text in enumerate(lines, start=1):
            if (re.search(r"\bKeyBuilder\s*\.\s*buildKey\b", text)
                    and re.search(r"\bTYPE_AES\w*\b", text)):
                for match in re.finditer(r"\bLENGTH_AES_(128|192|256)\b", text):
                    found.setdefault(int(match.group(1)), (path, line_no, text))
            for match in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*(\d+)\b", text):
                name = match.group(1).upper()
                value = int(match.group(2))
                if "AES" not in name or "KEY" not in name:
                    continue
                bits: int | None = None
                if "BYTE" in name and value in {16, 24, 32}:
                    bits = value * 8
                elif "BIT" in name and value in {128, 192, 256}:
                    bits = value
                elif name in {"AES_KEY_SIZE", "AES_KEY_LENGTH"} and value in {128, 192, 256}:
                    bits = value
                if bits is not None:
                    found.setdefault(bits, (path, line_no, text))
    return found


def _dh_modulus_bits(
    lines: list[str], ticket_line: int, source_at_line: str,
    sources: list[tuple[str, list[str]]],
) -> tuple[int, str, int, str] | None:
    if "DH" not in source_at_line.upper():
        return None
    block = _method_block_at(lines, ticket_line - 1)
    if block is None:
        return None
    body = "\n".join(lines[block["start"]:block["end"] + 1])
    if not re.search(r"\b(?:KeyPairGenerator|KeyGenerator)\b", body, re.I):
        return None
    spec_match = re.search(r"\bDHParameterSpec\s*\(\s*([A-Za-z_]\w*)", body)
    if not spec_match:
        return None
    modulus_symbol = spec_match.group(1)
    bigint_bindings: dict[str, set[str]] = {}
    text_constants: dict[str, list[tuple[str, str, int, str]]] = {}
    for path, source_lines in sources:
        for line_no, text in enumerate(source_lines, start=1):
            binding = re.search(
                r"\b([A-Za-z_]\w*)\s*=\s*new\s+BigInteger\s*\(\s*([A-Za-z_]\w*)\s*,\s*16\s*\)",
                text,
            )
            if binding:
                bigint_bindings.setdefault(binding.group(1), set()).add(binding.group(2))
            text_match = re.search(
                r"\b([A-Za-z_]\w*)\s*=\s*[\"']([0-9A-Fa-f]{128,})[\"']",
                text,
            )
            if text_match:
                text_constants.setdefault(text_match.group(1), []).append(
                    (text_match.group(2), path, line_no, text))
    bound_symbols = bigint_bindings.get(modulus_symbol)
    if bound_symbols and len(bound_symbols) != 1:
        return None
    text_symbol = next(iter(bound_symbols)) if bound_symbols else modulus_symbol
    entries = text_constants.get(text_symbol) or []
    if not entries or len({entry[0].lower() for entry in entries}) != 1:
        return None
    hex_value, path, line_no, text = entries[0]
    bits = int(hex_value, 16).bit_length()
    if bits < 512:
        return None
    return bits, path, line_no, text


def _hmac_key_builder_context(lines: list[str], ticket_line: int) -> bool:
    """True when the current HMAC-only method builds a SecretKeySpec."""
    block = _method_block_at(lines, ticket_line - 1)
    if block is None:
        local = "\n".join(lines[max(0, ticket_line - 6):ticket_line + 5])
        guarded = bool(
            re.search(r"\b(?:Assert\s*\.\s*isTrue|assert)\s*\([^;\n]*\bisHmac\s*\(", local, re.I)
            or re.search(r"\bif\s*\(\s*!\s*[A-Za-z_]\w*\s*\.\s*isHmac\s*\(", local, re.I)
        )
        return bool(guarded
                    and re.search(r"\bSecretKeySpec\s*\(", local, re.I))
    body = "\n".join(lines[block["start"]:block["end"] + 1])
    # Accept an assertion or a negated guard, rather than a bare
    # ``if (alg.isHmac())`` branch inside a polymorphic method.
    hmac_guard = bool(
        re.search(r"\b(?:Assert\s*\.\s*isTrue|assert)\s*\([^;\n]*\bisHmac\s*\(", body, re.I)
        or re.search(r"\bif\s*\(\s*!\s*[A-Za-z_]\w*\s*\.\s*isHmac\s*\(", body, re.I)
    )
    if not hmac_guard:
        return False
    if re.search(r"\bSecretKeySpec\s*\(", body, re.I):
        return True
    method_name = str(block.get("name") or "")
    if not method_name:
        return False
    body_without_decl = "\n".join(lines[block["start"] + 1:block["end"] + 1])
    if not re.search(rf"\b{re.escape(method_name)}\s*\(", body_without_decl, re.I):
        return False
    for other in _method_blocks(lines):
        if other["start"] == block["start"] or other["name"] != method_name:
            continue
        other_body = "\n".join(lines[other["start"]:other["end"] + 1])
        if re.search(r"\bSecretKeySpec\s*\(", other_body, re.I):
            return True
    return False


def _hash_callsite(source_at_line: str) -> str | None:
    match = re.search(
        r"\bMessageDigest\s*\.\s*getInstance\s*\(\s*[\"']([^\"']+)[\"']",
        source_at_line,
        re.I,
    )
    if not match:
        return None
    return _HASH_ALGORITHMS.get(match.group(1).strip().lower())


def _mode_supported_by_callsite(mode: str, source_at_line: str,
                                method_body: str) -> bool:
    compact_mode = re.sub(r"[^a-z0-9]", "", mode.lower())
    if not compact_mode:
        return False
    compact_context = re.sub(r"[^a-z0-9]", "", (source_at_line + "\n" + method_body).lower())
    if compact_mode in compact_context:
        return True
    aliases = {
        "hmacsha256": ("hs256", "hmacsha256"),
        "hmacsha384": ("hs384", "hmacsha384"),
        "hmacsha512": ("hs512", "hmacsha512"),
        "hmacsha1": ("hs1", "hmacsha1"),
        "hmacmd5": ("hmacmd5",),
    }
    return any(alias in compact_context for alias in aliases.get(compact_mode, ()))


_MAX_HMAC_LITERAL_BYTES = 1_000_000


def _ast_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _positive_int_constant(node: ast.AST) -> int | None:
    if (isinstance(node, ast.Constant)
            and isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and node.value > 0):
        return node.value
    return None


def _static_literal_bytes(node: ast.AST | None) -> _StaticLiteralBytes | None:
    """Resolve only a literal str/bytes or a literal repetition by an int."""
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            data = node.value.encode("utf-8")
        elif isinstance(node.value, bytes):
            data = node.value
        else:
            return None
        if not data or len(data) > _MAX_HMAC_LITERAL_BYTES:
            return None
        return _StaticLiteralBytes(data, 1)
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Mult):
        return None
    left_literal = _static_literal_bytes(node.left)
    right_repeat = _positive_int_constant(node.right)
    if left_literal is not None and right_repeat is not None:
        repeat = left_literal.repeat * right_repeat
        if len(left_literal.base) * repeat > _MAX_HMAC_LITERAL_BYTES:
            return None
        return _StaticLiteralBytes(left_literal.base, repeat)
    right_literal = _static_literal_bytes(node.right)
    left_repeat = _positive_int_constant(node.left)
    if right_literal is not None and left_repeat is not None:
        repeat = right_literal.repeat * left_repeat
        if len(right_literal.base) * repeat > _MAX_HMAC_LITERAL_BYTES:
            return None
        return _StaticLiteralBytes(right_literal.base, repeat)
    return None


def _combined_ast_parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def _same_scope_nodes(scope: ast.AST) -> list[ast.AST]:
    """Walk one scope without descending into nested functions/classes."""
    out: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return out


def _enclosing_function(
    node: ast.AST, parents: dict[ast.AST, ast.AST],
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    current: ast.AST | None = node
    while current is not None:
        current = parents.get(current)
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
    return None


def _function_parameter_names(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    args = function.args
    names = {
        arg.arg for arg in
        [*args.posonlyargs, *args.args, *args.kwonlyargs]
    }
    if args.vararg is not None:
        names.add(args.vararg.arg)
    if args.kwarg is not None:
        names.add(args.kwarg.arg)
    return names


def _import_binds_name(node: ast.AST, name: str) -> bool:
    if not isinstance(node, (ast.Import, ast.ImportFrom)):
        return False
    for alias in node.names:
        bound = alias.asname or alias.name.split(".", 1)[0]
        if bound == name:
            return True
    return False


def _source_line(source: list[str], line: int) -> str:
    if 1 <= line <= len(source):
        return source[line - 1]
    return ""


def _resolve_local_static_assignment(
    scope: ast.FunctionDef | ast.AsyncFunctionDef,
    name: str,
    call_line: int,
    source: list[str],
    parents: dict[ast.AST, ast.AST],
) -> tuple[str, _StaticLiteralBytes | None, int, str]:
    """Resolve a same-function local; distinguish absent from dynamic."""
    values: list[tuple[_StaticLiteralBytes, int]] = []
    handled_stores: set[int] = set()
    for node in _same_scope_nodes(scope):
        line = getattr(node, "lineno", None)
        if line is None or line > call_line:
            continue
        if isinstance(node, ast.Assign):
            if parents.get(node) is not scope:
                continue
            if (len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == name):
                literal = _static_literal_bytes(node.value)
                if literal is not None:
                    values.append((literal, int(node.lineno)))
                    handled_stores.add(id(node.targets[0]))
        elif isinstance(node, ast.AnnAssign):
            if parents.get(node) is not scope:
                continue
            if (isinstance(node.target, ast.Name)
                    and node.target.id == name
                    and node.value is not None):
                literal = _static_literal_bytes(node.value)
                if literal is not None:
                    values.append((literal, int(node.lineno)))
                    handled_stores.add(id(node.target))

    dynamic = False
    for node in _same_scope_nodes(scope):
        line = getattr(node, "lineno", None)
        if line is None or line > call_line:
            continue
        if (isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and node.id == name
                and id(node) not in handled_stores):
            dynamic = True
            break
        if _import_binds_name(node, name):
            dynamic = True
            break
    if dynamic or (values and len({item[0].identity for item in values}) != 1):
        return "unresolved", None, 0, ""
    if values:
        literal, line = values[0]
        return "bound", literal, line, _source_line(source, line)
    return "none", None, 0, ""


def _resolve_module_assignment(
    module: ast.Module,
    name: str,
    source: list[str],
) -> tuple[_StaticLiteralBytes | None, int, str]:
    """Resolve one unique module-level literal assignment."""
    values: list[tuple[_StaticLiteralBytes, int]] = []
    handled_stores: set[int] = set()
    for stmt in module.body:
        if isinstance(stmt, ast.Assign):
            if (len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and stmt.targets[0].id == name):
                literal = _static_literal_bytes(stmt.value)
                if literal is not None:
                    values.append((literal, int(stmt.lineno)))
                    handled_stores.add(id(stmt.targets[0]))
        elif isinstance(stmt, ast.AnnAssign):
            if (isinstance(stmt.target, ast.Name)
                    and stmt.target.id == name
                    and stmt.value is not None):
                literal = _static_literal_bytes(stmt.value)
                if literal is not None:
                    values.append((literal, int(stmt.lineno)))
                    handled_stores.add(id(stmt.target))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == name:
            # A module function with this name makes a bare Name reference
            # ambiguous for key bytes; only an explicit zero-arg Call can use it.
            return None, 0, ""

    for node in _same_scope_nodes(module):
        if (isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and node.id == name
                and id(node) not in handled_stores):
            return None, 0, ""
        if _import_binds_name(node, name):
            return None, 0, ""
    if not values or len({item[0].identity for item in values}) != 1:
        return None, 0, ""
    literal, line = values[0]
    return literal, line, _source_line(source, line)


def _resolve_same_file_fixture(
    module: ast.Module,
    name: str,
    source: list[str],
) -> tuple[_StaticLiteralBytes | None, int, str]:
    """Resolve a zero-argument same-file fixture/helper returning a literal."""
    if not name:
        return None, 0, ""
    functions = [
        stmt for stmt in module.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
        and stmt.name == name
    ]
    if len(functions) != 1:
        return None, 0, ""
    # A module variable/import with the same name makes fixture resolution
    # ambiguous.  A bare module assignment is checked separately.
    for node in _same_scope_nodes(module):
        if (isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and node.id == name):
            return None, 0, ""
        if _import_binds_name(node, name):
            return None, 0, ""

    function = functions[0]
    if _function_parameter_names(function):
        return None, 0, ""
    nodes = _same_scope_nodes(function)
    if any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in nodes):
        return None, 0, ""
    returns: list[tuple[_StaticLiteralBytes, int]] = []
    for node in nodes:
        if not isinstance(node, ast.Return):
            continue
        literal = _static_literal_bytes(node.value)
        if literal is None:
            return None, 0, ""
        returns.append((literal, int(node.lineno)))
    if not returns or len({item[0].identity for item in returns}) != 1:
        return None, 0, ""
    literal, line = returns[0]
    return literal, line, _source_line(source, line)


def _find_ticket_call(
    tree: ast.Module, ticket_line: int, ticket_call: str,
) -> ast.Call | None:
    symbols = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", ticket_call or "")
    if not symbols:
        return None
    symbol = symbols[-1]
    matches: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", start) or start
        if start is None or not (int(start) <= ticket_line <= int(end)):
            continue
        func_name = _ast_dotted_name(node.func)
        if func_name.split(".")[-1] == symbol:
            matches.append(node)
    return matches[0] if len(matches) == 1 else None


def _hmac_key_argument(call: ast.Call, ticket_call: str) -> ast.AST | None:
    func_name = _ast_dotted_name(call.func).lower()
    candidate = str(ticket_call or "").lower()
    is_jwt = any(token in func_name or token in candidate
                 for token in ("jwt", "jws"))
    is_hmac = "hmac" in func_name or "hmac" in candidate
    if not is_jwt and not is_hmac:
        return None
    for keyword in call.keywords:
        if keyword.arg == "key":
            return keyword.value
    symbol = func_name.split(".")[-1]
    if is_jwt and symbol in {"encode", "decode"} and len(call.args) >= 2:
        return call.args[1]
    if (is_hmac
            and (symbol in {"new", "digest", "hmac"} or symbol.startswith("hmac"))
            and call.args):
        return call.args[0]
    return None


def _hmac_literal_key_size(
    source: list[str], ticket_line: int, ticket_call: str,
) -> _HmacLiteralKeySize | None:
    """Resolve an HMAC key size from an explicit same-file Python literal.

    Only four statically visible forms are accepted: a literal at the ticket
    callsite, a literal assigned in the same function, a module-level literal
    assignment, or a same-file zero-argument fixture returning a literal.
    Dynamic expressions, cross-file fixtures, and ambiguous bindings are left
    unresolved so the existing evidence gate continues to fail closed.
    """
    if not source:
        return None
    try:
        tree = ast.parse("\n".join(source))
    except (SyntaxError, ValueError):
        return None
    parents = _combined_ast_parents(tree)
    call = _find_ticket_call(tree, ticket_line, ticket_call)
    if call is None:
        return None
    key_expr = _hmac_key_argument(call, ticket_call)
    if key_expr is None:
        return None

    source_kind = ""
    literal: _StaticLiteralBytes | None = None
    line = 0
    raw = ""

    direct = _static_literal_bytes(key_expr)
    if direct is not None:
        source_kind = "direct"
        literal = direct
        line = int(getattr(key_expr, "lineno", ticket_line) or ticket_line)
        raw = _source_line(source, line)
    elif isinstance(key_expr, ast.Name):
        name = key_expr.id
        function = _enclosing_function(key_expr, parents)
        if function is not None:
            status, local_literal, local_line, local_raw = (
                _resolve_local_static_assignment(
                    function, name, ticket_line, source, parents))
            if status == "bound":
                source_kind = "local"
                literal = local_literal
                line = local_line
                raw = local_raw
            elif status == "unresolved":
                return None
            elif name in _function_parameter_names(function):
                # A pytest fixture parameter is resolved by a same-file
                # zero-argument fixture function, never by a module constant.
                fixture, fixture_line, fixture_raw = _resolve_same_file_fixture(
                    tree, name, source)
                if fixture is not None:
                    source_kind = "fixture"
                    literal = fixture
                    line = fixture_line
                    raw = fixture_raw
            else:
                module_literal, module_line, module_raw = _resolve_module_assignment(
                    tree, name, source)
                if module_literal is not None:
                    source_kind = "module"
                    literal = module_literal
                    line = module_line
                    raw = module_raw
        else:
            module_literal, module_line, module_raw = _resolve_module_assignment(
                tree, name, source)
            if module_literal is not None:
                source_kind = "module"
                literal = module_literal
                line = module_line
                raw = module_raw
    elif isinstance(key_expr, ast.Call):
        func_name = _ast_dotted_name(key_expr.func)
        if (not key_expr.args and not key_expr.keywords
                and func_name and "." not in func_name):
            fixture, fixture_line, fixture_raw = _resolve_same_file_fixture(
                tree, func_name, source)
            if fixture is not None:
                source_kind = "fixture"
                literal = fixture
                line = fixture_line
                raw = fixture_raw

    if literal is None or not source_kind:
        return None
    rule = f"hmac_python_{source_kind}_literal_key_size"
    reason = (
        f"{source_kind} static HMAC key literal gives "
        f"{literal.byte_count} bytes ({literal.bit_count} bits)"
    )
    return _HmacLiteralKeySize(
        bits=literal.bit_count,
        byte_count=literal.byte_count,
        line=line,
        raw=raw,
        source_kind=source_kind,
        rule=rule,
        reason=reason,
    )


def apply_crypto_fix(
    row: dict[str, Any],
    ticket: dict[str, Any],
    repo_root: str | Path | None = None,
    *,
    rules_version: str = CRYPTO_FIX_RULES_VERSION,
) -> dict[str, Any]:
    """Return a copy of ``row`` with safe, auditable crypto-fact repairs."""
    if rules_version not in SUPPORTED_CRYPTO_FIX_RULES_VERSIONS:
        raise ValueError(f"unsupported crypto fix rules version: {rules_version!r}")
    fixed = copy.deepcopy(row)
    fact = dict(fixed.get("fact") or {})
    if not fact:
        fixed["crypto_fix_audit"] = {
            "enabled": True,
            "rules_version": rules_version,
            "corrections": [],
            "correction_count": 0,
            "skipped": "empty_fact",
        }
        return fixed

    field_evidence = {
        str(key): [str(x) for x in (value or [])]
        for key, value in (fixed.get("field_evidence") or {}).items()
    }
    evidence = fixed.setdefault("evidence", [])
    corrections: list[dict[str, Any]] = []
    file_rel = str(ticket.get("file") or "")
    ticket_line = int(ticket.get("line") or 0)
    source = _source_lines(repo_root, file_rel)
    source_at_line = source[ticket_line - 1] if 1 <= ticket_line <= len(source) else ""
    class_sources = _class_source_lines(repo_root, file_rel)
    ticket_method = _method_block_at(source, ticket_line - 1) if source else None
    method_body = ""
    if ticket_method is not None:
        method_body = "\n".join(
            source[ticket_method["start"]:ticket_method["end"] + 1])

    # 1. Reject placeholders instead of accepting a guessed label.
    for field_name in ("curve", "mode"):
        value = fact.get(field_name)
        if _is_placeholder(value):
            _set_field(
                fact, field_evidence, corrections, field_name, None,
                "placeholder_rejected", [],
                f"{field_name} value {value!r} is a placeholder, not evidence",
            )

    # 2. Restore a signature primitive when the ticket calls the explicit
    # SigningKey.generate callsite.  Generic key-generation helpers are left
    # alone because they can be used for ECDH as well.
    if (str(fact.get("primitive") or "") == "ECDH"
            and re.search(r"\bSigningKey\s*\.\s*generate\s*\(", source_at_line, re.I)):
        eid = _add_evidence(
            fixed, file_path=file_rel, line=ticket_line,
            raw_code=source_at_line, supports=["primitive"],
            summary="ticket line invokes SigningKey.generate",
        )
        _set_field(
            fact, field_evidence, corrections, "primitive", "ECDSA",
            "ecdsa_signing_key_generate", [eid],
            "SigningKey.generate identifies an ECDSA signing key",
        )

    # 3. Direct MessageDigest callsite: replace a hash/HMAC mix-up and clear
    # modes that do not apply to a hash primitive.
    direct_hash = _hash_callsite(source_at_line)
    if direct_hash is not None:
        eid = _add_evidence(
            fixed, file_path=file_rel, line=ticket_line,
            raw_code=source_at_line, supports=["primitive"],
            summary=f"ticket line invokes MessageDigest({direct_hash})",
        )
        if fact.get("primitive") != direct_hash:
            _set_field(
                fact, field_evidence, corrections, "primitive", direct_hash,
                "direct_message_digest_callsite", [eid],
                f"ticket line directly invokes MessageDigest({direct_hash})",
            )
    primitive = str(fact.get("primitive") or "")
    if primitive in _HASH_PRIMITIVES and fact.get("mode") is not None:
        _set_field(
            fact, field_evidence, corrections, "mode", None,
            "hash_mode_not_applicable", [],
            f"{primitive} is a hash primitive and does not carry an HMAC mode",
        )

    # 4. Explicit HMAC-only key builders: require a same-method isHmac()
    # assertion plus a SecretKeySpec construction (directly or through a
    # same-named overload).
    if primitive == "UNKNOWN" and source and _hmac_key_builder_context(
            source, ticket_line):
        eid = _add_evidence(
            fixed, file_path=file_rel, line=ticket_line,
            raw_code=source_at_line, supports=["primitive"],
            summary="HMAC-only key builder guarded by isHmac()",
        )
        _set_field(
            fact, field_evidence, corrections, "primitive", "HMAC",
            "explicit_hmac_key_builder", [eid],
            "same method checks alg.isHmac() and builds a SecretKeySpec",
        )
        primitive = "HMAC"

    # 4b. v3: when an HMAC key size is explicitly visible as a static literal
    # in the same Python source, repair it deterministically.  This handles
    # both null and mis-counted values (for example, counting quote
    # delimiters) while leaving dynamic and cross-file bindings untouched.
    if (rules_version in {CRYPTO_FIX_RULES_VERSION_V3,
                          CRYPTO_FIX_RULES_VERSION_V3_1,
                          CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1}
            and primitive == "HMAC" and source and file_rel.endswith(".py")):
        ticket_call = str((ticket.get("candidate") or {}).get("call") or "")
        resolved_key = _hmac_literal_key_size(source, ticket_line, ticket_call)
        if resolved_key is not None and fact.get("key_size") != resolved_key.bits:
            eid = _add_evidence(
                fixed,
                file_path=file_rel,
                line=resolved_key.line,
                raw_code=resolved_key.raw,
                supports=["key_size"],
                summary=(
                    f"static HMAC key literal ({resolved_key.byte_count} bytes, "
                    f"{resolved_key.bits} bits)"
                ),
            )
            _set_field(
                fact, field_evidence, corrections, "key_size",
                resolved_key.bits, resolved_key.rule, [eid],
                resolved_key.reason,
            )

    # 4c. w5-pqc-name-fix-v1: strict source-name rules for PQC/Hybrid
    # primitives.  The earlier PQC parser matches generic parameter substrings
    # and can mis-read identifiers such as SLH_DSA_128_PRIVATE_KEY_SIZE_BYTES.
    # This version resolves exact same-file/class string constants and literals
    # at the ticket callsite (composite ML-DSA+Ed25519/Ed448 names, strict
    # SLH-DSA SHA2/SHAKE parameter sets) and the sibling XWing MLKEMParameters
    # parameter for X-Wing KEM wrappers.  Dynamic, missing or ambiguous names
    # stay untouched.
    pqc_name_resolved = False
    if rules_version == CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1:
        if primitive in {"ML-DSA", "ML-KEM", "Hybrid", "UNKNOWN", ""}:
            composite = _hybrid_composite_source_mode(
                source_at_line, class_sources, file_rel, ticket_line)
            if composite is not None:
                canonical, cpath, cline, craw = composite
                needs_primitive = fact.get("primitive") != "Hybrid"
                needs_mode = fact.get("mode") != canonical
                if needs_primitive or needs_mode:
                    supports = [name for name, needed in (
                        ("primitive", needs_primitive), ("mode", needs_mode))
                        if needed]
                    eid = _add_evidence(
                        fixed, file_path=cpath, line=cline, raw_code=craw,
                        supports=supports,
                        summary=f"explicit composite signature name {canonical}",
                    )
                    if needs_primitive:
                        _set_field(
                            fact, field_evidence, corrections, "primitive",
                            "Hybrid", "hybrid_composite_algorithm_name", [eid],
                            f"source algorithm name {canonical} is an "
                            "ML-DSA + classical composite signature",
                        )
                    if needs_mode:
                        _set_field(
                            fact, field_evidence, corrections, "mode",
                            canonical, "hybrid_composite_algorithm_name", [eid],
                            f"source algorithm constant/literal fixes composite "
                            f"name {canonical}",
                        )
                primitive = "Hybrid"
                pqc_name_resolved = True
        if primitive == "SLH-DSA" and not pqc_name_resolved:
            slh_mode = _slh_dsa_source_mode(
                source_at_line, class_sources, file_rel, ticket_line)
            if slh_mode is not None:
                canonical, cpath, cline, craw = slh_mode
                if fact.get("mode") != canonical:
                    eid = _add_evidence(
                        fixed, file_path=cpath, line=cline, raw_code=craw,
                        supports=["mode"],
                        summary=f"explicit SLH-DSA parameter set {canonical}",
                    )
                    _set_field(
                        fact, field_evidence, corrections, "mode", canonical,
                        "slh_dsa_parameter_set_name", [eid],
                        f"source constant/literal fixes SLH-DSA parameter set "
                        f"{canonical}",
                    )
                pqc_name_resolved = True
        if (primitive in {"Hybrid", "ML-KEM", "ML-DSA", "UNKNOWN", ""}
                and not pqc_name_resolved):
            xwing_mode = _xwing_mlkem_source_mode(
                repo_root, file_rel, source_at_line)
            if xwing_mode is not None:
                canonical, cpath, cline, craw = xwing_mode
                needs_primitive = fact.get("primitive") != "ML-KEM"
                needs_mode = fact.get("mode") != canonical
                if needs_primitive or needs_mode:
                    supports = [name for name, needed in (
                        ("primitive", needs_primitive), ("mode", needs_mode))
                        if needed]
                    eid = _add_evidence(
                        fixed, file_path=cpath, line=cline, raw_code=craw,
                        supports=supports,
                        summary=f"X-Wing sibling ML-KEM parameter {canonical}",
                    )
                    if needs_primitive:
                        _set_field(
                            fact, field_evidence, corrections, "primitive",
                            "ML-KEM", "xwing_sibling_mlkem_parameter", [eid],
                            f"X-Wing wrapper consumes the ML-KEM share ({canonical})",
                        )
                    if needs_mode:
                        _set_field(
                            fact, field_evidence, corrections, "mode",
                            canonical, "xwing_sibling_mlkem_parameter", [eid],
                            f"same-directory X-Wing siblings fix ML-KEM "
                            f"parameter {canonical}",
                        )
                primitive = "ML-KEM"
                pqc_name_resolved = True

    # 5. PQC parameter sets are accepted only when the ticket-local preview
    # or inspect window explicitly exposes exactly one parameter set for the
    # same primitive.  Repository-wide or knowledge tokens are never used.
    skip_generic_pqc = (
        rules_version == CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1
        and (pqc_name_resolved or primitive == "SLH-DSA"))
    if primitive in _PQC_MODES and not skip_generic_pqc:
        if rules_version in {CRYPTO_FIX_RULES_VERSION_V2,
                             CRYPTO_FIX_RULES_VERSION_V3,
                             CRYPTO_FIX_RULES_VERSION_V3_1,
                             CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1}:
            valid_modes, excluded_modes, ids = _local_pqc_modes_v2(
                evidence, source, file_rel, ticket_line, primitive)
            if len(valid_modes) == 1:
                mode = valid_modes[0]
                if fact.get("mode") != mode:
                    _set_field(
                        fact, field_evidence, corrections, "mode", mode,
                        "explicit_pqc_parameter_set", ids,
                        f"ticket-local execution/doc evidence contains parameter set {mode}",
                    )
            elif not valid_modes and fact.get("mode") is not None:
                current_mode = _single_canonical_pqc_mode(primitive, fact.get("mode"))
                if current_mode in excluded_modes:
                    _set_field(
                        fact, field_evidence, corrections, "mode", None,
                        "pqc_exception_string_mode_rejected", ids,
                        f"mode {current_mode} is supported only by an exception/matcher string, "
                        "not execution evidence",
                    )
        else:
            local_mode = _local_pqc_mode(evidence, file_rel, ticket_line, primitive)
            if local_mode is not None:
                mode, ids = local_mode
                if fact.get("mode") != mode:
                    _set_field(
                        fact, field_evidence, corrections, "mode", mode,
                        "explicit_pqc_parameter_set", ids,
                        f"ticket-local source evidence contains parameter set {mode}",
                    )

    # 5b. v2 explicit EC callsite normalization and dynamic-curve rejection.
    # These rules use the exact ticket callsite and never infer a curve from
    # a sibling method or a whole-file constant.
    if (rules_version in {CRYPTO_FIX_RULES_VERSION_V2,
                          CRYPTO_FIX_RULES_VERSION_V3,
                          CRYPTO_FIX_RULES_VERSION_V3_1,
                          CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1}
            and source_at_line):
        ec_callsite = _ec_callsite(source_at_line)
        if ec_callsite is not None:
            ec_kind, ec_token = ec_callsite
            if ec_kind == "explicit" and ec_token:
                if ec_token.upper() in {"ED25519", "ED448"}:
                    self_named = "Ed25519" if ec_token.upper() == "ED25519" else "Ed448"
                    if fact.get("primitive") != self_named or fact.get("curve") != self_named:
                        eid = _add_evidence(
                            fixed, file_path=file_rel, line=ticket_line,
                            raw_code=source_at_line, supports=["primitive", "curve"],
                            summary=f"explicit self-named {self_named} generation",
                        )
                        if fact.get("primitive") != self_named:
                            _set_field(
                                fact, field_evidence, corrections, "primitive", self_named,
                                "ec_self_named_callsite", [eid],
                                f"ticket callsite explicitly generates {self_named}",
                            )
                            primitive = self_named
                        if fact.get("curve") != self_named:
                            _set_field(
                                fact, field_evidence, corrections, "curve", self_named,
                                "ec_self_named_callsite", [eid],
                                f"ticket callsite explicitly generates {self_named}",
                            )
                elif primitive in {"ECDSA", "ECDH"}:
                    canonical = _canonical_ec_curve(ec_token)
                    if fact.get("curve") != canonical:
                        eid = _add_evidence(
                            fixed, file_path=file_rel, line=ticket_line,
                            raw_code=source_at_line, supports=["curve"],
                            summary=f"explicit EC curve at callsite ({canonical})",
                        )
                        _set_field(
                            fact, field_evidence, corrections, "curve", canonical,
                            "ec_explicit_callsite_curve", [eid],
                            f"ticket callsite explicitly selects curve {canonical}",
                        )
            elif ec_kind == "dynamic" and primitive in {"ECDSA", "ECDH"} and fact.get("curve") is not None:
                ids = list(field_evidence.get("curve") or [])
                if not ids:
                    preview_id = next((
                        str(_get(unit, "evidence_id", "") or "")
                        for unit in evidence
                        if str(_get(unit, "source_tool", "") or "") == "preview"
                    ), "")
                    ids = [preview_id] if preview_id else []
                old_curve = fact.get("curve")
                _set_field(
                    fact, field_evidence, corrections, "curve", None,
                    "dynamic_ec_curve_rejected", ids,
                    f"curve {old_curve} is not fixed at the ticket callsite; the argument is dynamic",
                )

    # 5c. v3.1: resolve the curve argument through a static same-file Python
    # binding (direct constructor, unique same-function assignment, or unique
    # module-level assignment).  This is the EC analogue of the HMAC v3 literal
    # rules and only fires for EC primitives with a missing or mismatched
    # curve; dynamic, parameter-fed, and ambiguous bindings stay untouched.
    if (rules_version in {CRYPTO_FIX_RULES_VERSION_V3_1,
                          CRYPTO_FIX_RULES_VERSION_PQC_NAME_V1}
            and primitive in {"ECDSA", "ECDH"}
            and source and file_rel.endswith(".py")):
        ticket_call = str((ticket.get("candidate") or {}).get("call") or "")
        binding = _ec_curve_binding(source, ticket_line, ticket_call)
        if binding is not None:
            canonical, kind, bind_line, bind_raw = binding
            if canonical and fact.get("curve") != canonical:
                eid = _add_evidence(
                    fixed, file_path=file_rel, line=bind_line,
                    raw_code=bind_raw, supports=["curve"],
                    summary=f"{kind} EC curve binding selects {canonical}",
                )
                _set_field(
                    fact, field_evidence, corrections, "curve", canonical,
                    f"ec_python_{kind}_curve_binding", [eid],
                    f"curve {canonical} comes from a unique {kind}-scope "
                    "constructor binding in the ticket file",
                )

    # 6. DSA signature modes come only from an explicit Signature.getInstance
    # literal or a uniquely resolved constant at that callsite.  DSA keygen
    # sites intentionally remain mode=null.
    if primitive == "DSA" and source_at_line:
        dsa_mode = _dsa_signature_mode(source_at_line, class_sources)
        if dsa_mode is not None:
            mode, const_path, const_line, const_raw = dsa_mode
            if const_path:
                eid = _add_evidence(
                    fixed, file_path=const_path, line=const_line,
                    raw_code=const_raw, supports=["mode"],
                    summary=f"explicit DSA signature constant {mode}",
                )
                rule = "dsa_constant_mode"
            else:
                eid = _add_evidence(
                    fixed, file_path=file_rel, line=ticket_line,
                    raw_code=source_at_line, supports=["mode"],
                    summary=f"explicit DSA signature literal {mode}",
                )
                rule = "dsa_literal_mode"
            if fact.get("mode") != mode:
                _set_field(
                    fact, field_evidence, corrections, "mode", mode,
                    rule, [eid], "explicit DSA Signature.getInstance algorithm",
                )

    # 7. AES key size from an explicit AES key builder or a unique
    # AES-key-size constant on the current class / directly implemented type.
    if (primitive == "AES" and "AES" in source_at_line.upper()
            and class_sources):
        candidates = _aes_key_size_candidates(class_sources)
        if len(candidates) == 1:
            bits, (path, line_no, raw) = next(iter(candidates.items()))
            if fact.get("key_size") != bits:
                eid = _add_evidence(
                    fixed, file_path=path, line=line_no, raw_code=raw,
                    supports=["key_size"],
                    summary=f"explicit AES key-size constant ({bits} bits)",
                )
                _set_field(
                    fact, field_evidence, corrections, "key_size", bits,
                    "aes_explicit_key_size", [eid],
                    f"linked AES key builder/constant gives {bits} bits",
                )

    # 8. DH key size only at a DH key-generation site whose DHParameterSpec
    # actually uses a uniquely resolvable modulus constant.  KeyFactory and
    # KeyAgreement sites deliberately keep key_size=null.
    if primitive == "DH" and source and class_sources:
        dh_bits = _dh_modulus_bits(source, ticket_line, source_at_line, class_sources)
        if dh_bits is not None:
            bits, path, line_no, raw = dh_bits
            if fact.get("key_size") != bits:
                eid = _add_evidence(
                    fixed, file_path=path, line=line_no, raw_code=raw,
                    supports=["key_size"],
                    summary=f"explicit DH modulus ({bits} bits)",
                )
                _set_field(
                    fact, field_evidence, corrections, "key_size", bits,
                    "dh_modulus_bits", [eid],
                    f"DHParameterSpec at keygen uses a {bits}-bit modulus",
                )

    # 9. A dynamic getter cannot support a concrete HMAC mode unless an
    # explicit mode literal is visible in the same callsite/method context.
    if (primitive == "HMAC" and fact.get("mode")
            and re.search(r"\b(?:getJcaName|getAlgorithm)\s*\(", source_at_line, re.I)
            and not _mode_supported_by_callsite(
                str(fact.get("mode")), source_at_line, method_body)):
        old_mode = fact.get("mode")
        _set_field(
            fact, field_evidence, corrections, "mode", None,
            "dynamic_hmac_mode_rejected", [],
            f"mode {old_mode} is not supported by the dynamic getter at the callsite",
        )

    fixed["fact"] = fact
    fixed["field_evidence"] = field_evidence
    fixed["evidence"] = evidence
    by_id = {
        str(_get(unit, "evidence_id", "") or ""): unit
        for unit in evidence
        if str(_get(unit, "evidence_id", "") or "")
    }
    for field_name, ids in field_evidence.items():
        for eid in ids:
            unit = by_id.get(eid)
            supports = _get(unit, "supports", None) if unit is not None else None
            if isinstance(supports, list) and supports and field_name not in supports:
                supports.append(field_name)
    fixed["crypto_fix_audit"] = {
        "enabled": True,
        "rules_version": rules_version,
        "corrections": corrections,
        "correction_count": len(corrections),
    }
    return fixed


def _unit_from_dict(data: dict[str, Any]) -> Any:
    from .s0 import EvidenceUnit

    focus = data.get("focus_line")
    return EvidenceUnit(
        evidence_id=str(data.get("evidence_id") or ""),
        kind=str(data.get("kind") or "local"),
        summary=str(data.get("summary") or ""),
        file_path=str(data.get("file_path") or ""),
        start_line=int(data.get("start_line") or 0),
        end_line=int(data.get("end_line") or 0),
        raw_code=str(data.get("raw_code") or ""),
        source_tool=str(data.get("source_tool") or ""),
        supports=list(data.get("supports") or []),
        confidence=float(data.get("confidence") or 0.0),
        focus_line=int(focus) if focus is not None else None,
    )


def finalize_result_with_crypto_fix(
    row: dict[str, Any],
    ticket: dict[str, Any],
    repo_root: str | Path | None,
    *,
    repo_map: Any = None,
    usage_resolver: str = "evidence_v2",
    usage_recall_threshold: float = 0.10,
    crypto_fix_rules_version: str = CRYPTO_FIX_RULES_VERSION,
    schema_profile: str = "legacy",
) -> dict[str, Any]:
    """Apply crypto repairs, then recompute the deterministic final decision.

    This is intentionally a post-S0 verifier layer.  It never feeds repaired
    facts back into the synthesis prompt or tool loop, so U2.2-only and
    U2.2+crypto-fix share identical model/tool traces.
    """
    from .s0 import (
        RepoMap,
        _field_required,
        _test_vector_rule,
        normalize_crypto_fact,
        validate_crypto_fact,
    )
    from .usage_evidence import resolve_usage_evidence
    from .usage_policy import UsageResolution, resolve_usage

    before = {
        "status": row.get("status"),
        "resolution_status": row.get("resolution_status"),
        "reason": row.get("reason"),
        "fact": copy.deepcopy(row.get("fact") or {}),
        "crypto_fact": copy.deepcopy(row.get("crypto_fact") or {}),
        "field_evidence": copy.deepcopy(row.get("field_evidence") or {}),
        "usage_resolution": copy.deepcopy(row.get("usage_resolution")),
        "usage_audit": copy.deepcopy(row.get("usage_audit")),
    }
    fixed = apply_crypto_fix(
        row, ticket, repo_root, rules_version=crypto_fix_rules_version)
    repair_audit = dict(fixed.get("crypto_fix_audit") or {})
    corrections = list(repair_audit.get("corrections") or [])
    if not corrections:
        # A post-verifier with nothing to repair must be a strict no-op.  This
        # keeps U2.2-only and U2.2+crypto-fix byte-comparable on untouched
        # rows and prevents accidental re-resolution drift.
        repair_audit.update({"before": before, "changed": False,
                             "after": copy.deepcopy(before)})
        fixed["crypto_fix_audit"] = repair_audit
        return fixed

    raw_fact = dict(fixed.get("fact") or {})
    normalized, _ = normalize_crypto_fact(
        {k: raw_fact.get(k) for k in CRYPTO_FIELDS}, ticket=ticket,
        schema_profile=schema_profile)
    fixed_evidence = list(fixed.get("evidence") or [])
    evidence_units = [_unit_from_dict(item) for item in fixed_evidence if isinstance(item, dict)]
    evidence_by_id = {unit.evidence_id: unit for unit in evidence_units if unit.evidence_id}

    validated_fact, filtered_evidence, validation_gaps, dropped = validate_crypto_fact(
        normalized, dict(fixed.get("field_evidence") or {}), evidence_by_id,
        ticket=ticket, schema_profile=schema_profile,
    )

    primitive = validated_fact.get("primitive")
    required_missing: list[str] = []
    if primitive in {None, "UNKNOWN"}:
        required_missing.append("primitive")
    else:
        for field_name in CRYPTO_FIELDS[1:]:
            if (_field_required(
                    field_name, primitive, ticket,
                    schema_profile=schema_profile)
                    and validated_fact.get(field_name) is None):
                required_missing.append(field_name)
    required_set = {"primitive", *required_missing}
    if primitive not in {None, "UNKNOWN"}:
        required_set.update(
            field_name for field_name in CRYPTO_FIELDS
            if _field_required(
                field_name, primitive, ticket, schema_profile=schema_profile)
        )
    blocking_gaps = [gap for gap in validation_gaps if gap.field in required_set]
    crypto_complete = bool(
        primitive not in {None, "UNKNOWN"}
        and not required_missing
        and not blocking_gaps
    )

    file_rel = str(ticket.get("file") or "")
    line = int(ticket.get("line") or 1)
    call = str((ticket.get("candidate") or {}).get("call") or "")
    map_obj = repo_map or (RepoMap(repo_root) if repo_root is not None else None)
    map_context: dict[str, Any] = {
        "imports": map_obj.imports_for(file_rel) if map_obj is not None else [],
        "classes": map_obj.classes_for(file_rel) if map_obj is not None else [],
        "enclosing_scope": map_obj.enclosing_scope(file_rel, line) if map_obj is not None else "",
        "callers": map_obj.callers(call) if map_obj is not None else [],
        "config_keys": map_obj.config_keys() if map_obj is not None else [],
    }

    usage_resolution: dict[str, Any] | None = None
    usage_audit: dict[str, Any] = {}
    if _test_vector_rule(ticket, schema_profile):
        usage_resolution = UsageResolution(
            "Test_Vector", "test_rule", "l4_test_rule", ["ev_0"], 1.0,
            "L4/test code forces Test_Vector",
        ).to_dict()
        if usage_resolver == "evidence_v2":
            usage_audit = {
                "mode": "evidence_v2",
                "status": "resolved",
                "value": "Test_Vector",
                "rule": "l4_test_rule",
            }
    elif usage_resolver == "evidence_v2":
        context = dict(map_context)
        context["protocol_usage"] = (
            map_obj.protocol_usage_context(file_rel, line) if map_obj is not None else {}
        )
        decision = resolve_usage_evidence(
            ticket,
            validated_fact,
            fixed.get("usage_candidates") or [],
            evidence_units,
            map_context=context,
            knowledge_evidence=fixed.get("knowledge_hints") or [],
            recall_threshold=usage_recall_threshold,
            enable_capability_probe=(schema_profile == "expansion-v1"),
        )
        usage_resolution = decision.resolution.to_dict()
        usage_audit = decision.to_audit()
    else:
        resolution = resolve_usage(
            ticket,
            validated_fact,
            fixed.get("usage_candidates") or [],
            evidence_units,
            map_context,
            knowledge_evidence=fixed.get("knowledge_hints") or [],
            test_vector_rule=False,
        )
        usage_resolution = resolution.to_dict()

    usage_value = str((usage_resolution or {}).get("value") or "")
    usage_resolved = bool(
        usage_value
        and usage_value != "Unknown"
        and not bool((usage_resolution or {}).get("manual_review"))
    )
    fact_out = dict(validated_fact)
    fact_out["usage"] = usage_value if usage_resolved else "Unknown"

    old_status = str(row.get("status") or "")
    old_resolution = str(row.get("resolution_status") or "")
    if crypto_complete and usage_resolved:
        status, resolution_status = "accepted", "resolved"
        reason = None
    elif crypto_complete:
        status, resolution_status = "accepted", "manual_review"
        reason = "usage unresolved after deterministic crypto repair"
    elif old_resolution == "resolved":
        status, resolution_status = "abstain", "abstain"
        reason = "crypto fact incomplete after deterministic repair"
    elif old_status == "accepted" and primitive not in {None, "UNKNOWN"}:
        status, resolution_status = "accepted", "manual_review"
        reason = row.get("reason") or "crypto fact incomplete after deterministic repair"
    else:
        status, resolution_status = "abstain", "abstain"
        reason = row.get("reason") or "crypto fact incomplete after deterministic repair"

    # Remove stale crypto gaps that the post-verifier has closed.  Usage gaps
    # remain visible when the final state is manual_review; a resolved row has
    # no remaining gaps by construction.
    existing_gaps = [dict(gap) for gap in (row.get("gaps") or [])
                     if isinstance(gap, dict)]
    if resolution_status == "resolved":
        remaining_gaps: list[dict[str, Any]] = []
    elif crypto_complete:
        remaining_gaps = [
            gap for gap in existing_gaps
            if str(gap.get("field") or "") not in CRYPTO_FIELDS
        ]
    else:
        still_open = set(required_missing) | {gap.field for gap in blocking_gaps}
        remaining_gaps = [
            gap for gap in existing_gaps
            if str(gap.get("field") or "") not in CRYPTO_FIELDS
            or str(gap.get("field") or "") in still_open
        ]

    fixed["status"] = status
    fixed["resolution_status"] = resolution_status
    fixed["reason"] = reason
    fixed["fact"] = fact_out
    fixed["crypto_fact"] = validated_fact
    fixed["field_evidence"] = filtered_evidence
    fixed["evidence"] = fixed_evidence
    fixed["gaps"] = remaining_gaps
    fixed["usage_resolution"] = usage_resolution
    if usage_audit:
        fixed["usage_audit"] = usage_audit
    else:
        fixed.pop("usage_audit", None)

    repair_audit.update({
        "before": before,
        "changed": True,
        "after": {
            "status": status,
            "resolution_status": resolution_status,
            "crypto_complete": crypto_complete,
            "required_missing": required_missing,
            "validation_gaps": [gap.to_dict() for gap in validation_gaps],
            "dropped_fields": dropped,
            "gaps_remaining": len(remaining_gaps),
            "usage_status": (usage_audit or {}).get("status"),
            "usage_value": usage_value or None,
        },
    })
    fixed["crypto_fix_audit"] = repair_audit
    return fixed
