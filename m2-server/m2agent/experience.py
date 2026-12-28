"""Recommender-style experience assets for structural audit hints.

Assets are constrained JSON data, not executable code.  They can only be
retrieved by structural ticket features (language, call family, source rule,
primitive hint, difficulty, API tokens) and can only carry two actions:

* ``evidence_hint``: guidance injected as non-evidence prompt context;
* ``tool_route``: a safe, placeholder-based route for one evidence gap.

The module is deliberately independent of model calls.  Runtime retrieval,
offline asset mining, compilation and tests all share the same validation and
matching logic.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable


ASSET_TYPES = ("evidence_hint", "tool_route")
ASSET_STATUSES = ("candidate", "passed", "kept", "rejected", "retired")
ALLOWED_TRIGGER_KEYS = {
    "language", "call_family", "source_rule_id", "primitive_hint",
    "difficulty", "l4", "l4_subtype", "api_tokens", "evidence_signals",
}
FORBIDDEN_TRIGGER_KEYS = {
    "repo", "repo_id", "repo_ids", "repository", "repositories", "file",
    "file_path", "filename", "path", "ticket", "ticket_id", "ticket_ids",
    "domain", "domain_whitelist",
}
ALLOWED_GAP_FIELDS = {"primitive", "mode", "curve", "key_size", "usage"}
ALLOWED_SUPPORTS = {"primitive", "mode", "curve", "key_size", "usage"}
ALLOWED_TOOLS = {
    "inspect_code_window", "grep_repo", "trace_symbol_def", "find_calls",
    "lookup_config",
}
ALLOWED_TOOL_ARG_KEYS = {
    "inspect_code_window": {"file", "line", "radius"},
    "grep_repo": {"pattern", "glob", "max_hits"},
    "trace_symbol_def": {"symbol", "from_file"},
    "find_calls": {"symbol", "max_hits"},
    "lookup_config": {"key_pattern", "max_hits"},
}
PLACEHOLDERS = {
    "{ticket.file}", "{ticket.line}", "{ticket.call}",
    "{ticket.call_symbol}", "{ticket.language}", "{gap.field}",
}

_REPO_ID_RE = re.compile(
    r"\b(?:seed|unseen|heldout|controlled)_[a-z0-9_]+\b", re.I)
_TICKET_ID_RE = re.compile(r"\bT-\d{4}-\d+\b", re.I)
_WINDOWS_PATH_RE = re.compile(r"\b[A-Za-z]:\\")
_PATH_EXT_RE = re.compile(
    r"(?:^|[\s'\"`(\[])(?:~?/|\.{1,2}/)?(?:[\w.-]+/)*[\w.-]+\."
    r"(?:py|java|go|ts|tsx|js|jsx|rs|c|cc|cpp|h|hpp|kt|scala|rb|php|cs|xml|json|ya?ml|properties|toml|env)\b",
    re.I,
)
_SLASH_TOKEN_RE = re.compile(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)+")
_SAFE_TRANSFORMATION_RE = re.compile(
    r"^(?:AES|RSA|DES|DESede|ChaCha20|ARC4)(?:/[A-Za-z0-9-]+){1,2}$",
    re.I,
)
_URI_RE = re.compile(r"\b(?:https?|file|ssh|git)://", re.I)
_TRAVERSAL_RE = re.compile(r"(^|[\s/\\])\.{1,2}([/\\]|$)")
_PATH_DIR_SEGMENTS = {
    "src", "source", "sources", "lib", "libs", "app", "apps", "pkg",
    "packages", "tests", "test", "spec", "specs", "config", "configs",
    "modules", "module", "internal", "core", "services", "service",
    "utils", "util", "include", "includes", "scripts", "resources",
    "main", "java", "kotlin", "python", "node_modules", "file", "files",
    "jwt", "jose", "crypto", "cryptography", "auth", "security", "api",
    "handlers", "handler", "controllers", "controller", "common", "shared",
}
_FORBIDDEN_TEXT = (
    "exec(", "eval(", "subprocess.", "os.system", "os.popen", "import ",
    "__import__", "; rm ", "curl ", "wget ",
)
_FORBIDDEN_PAYLOAD_KEYS = {
    "code", "python", "exec", "eval", "script", "shell", "command",
    "subprocess", "os_system", "repo", "repo_id", "repo_ids",
    "repository", "repositories", "file", "file_path", "filename", "path",
    "ticket_id", "ticket_ids", "domain", "domain_whitelist",
}
_STOP_TOKENS = {
    "self", "this", "void", "true", "false", "null", "none", "return",
    "the", "and", "for", "with", "from", "into",
}
_STANDARD_LITERAL_KEYS = {
    "algorithm", "alg", "cipher", "curve", "digest", "digestmod", "hash",
    "key_size", "keysize", "key_bits", "bits", "mode", "parameter_set",
    "transformation",
}
_CRYPTO_LITERAL_RE = re.compile(
    r"^(?:HS\d+|RS\d+|PS\d+|ES\d+|EdDSA|HMAC(?:-?SHA\d+)?|SHA-?\d+|MD5|"
    r"AES|RSA|ECDSA|ECDH|DSA|DH|Ed25519|Ed448|X25519|ChaCha20|DES|3DES|RC4|"
    r"GCM|CBC|CTR|CFB|OFB|P-\d+|secp\w+|NIST\w+|BRAINPOOL\w+|"
    r"ML-(?:KEM|DSA)|SLH-DSA)"
    r"(?:[-/](?:[A-Za-z0-9]+|NoPadding|PKCS1Padding|OAEPPadding))*$",
    re.I,
)


ASSET_PROPOSAL_SCHEMA = {
    "type": "object",
    "properties": {
        "assets": {
            "type": "array",
            "maxItems": 8,
            "items": {
                "type": "object",
                "properties": {
                    "asset_type": {"type": "string", "enum": list(ASSET_TYPES)},
                    "title": {"type": "string"},
                    "when": {"type": "object"},
                    "action": {"type": "object"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "rationale": {"type": "string"},
                },
                "required": ["asset_type", "title", "when", "action", "rationale"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["assets"],
    "additionalProperties": False,
}


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _norm(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower()


def _tokenize(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        parts = [str(item) for item in value]
    else:
        parts = [str(value)]
    out: set[str] = set()
    for part in parts:
        for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", part):
            low = token.lower()
            if len(low) >= 2 and low not in _STOP_TOKENS:
                out.add(low)
    return sorted(out)


def _is_l4(ticket: dict[str, Any]) -> bool:
    difficulty = str(ticket.get("difficulty") or "")
    subtype = str(ticket.get("l4_subtype") or "")
    return difficulty.endswith("L4_Hard_Negative") or subtype.endswith("TEST_CODE")


_CALL_FAMILY_CHAIN_RE = re.compile(
    r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\(\))?"
    r"(?:\.[A-Za-z_$][A-Za-z0-9_$]*(?:\(\))?)*$"
)


def _normalize_call_family(value: Any) -> str:
    """Remove call arguments so structural features never carry source snippets."""
    text = str(value or "").strip()
    previous = None
    while text and text != previous:
        previous = text
        text = re.sub(r"\([^()]*\)", "()", text)
    text = re.sub(r"[^A-Za-z0-9_.$>()]+", "", text).lower()
    return text[:120]


def is_valid_call_family(value: Any) -> bool:
    """Accept a short parameterless call chain, reject code-like snippets.

    Legitimate normalized call families are identifiers joined by dots, with
    empty parentheses allowed for zero-argument calls (e.g.
    ``wk.public_key().encrypt``).  Non-empty arguments, unbalanced parentheses,
    whitespace/operators, repeated dots, and overlong multiline remnants are
    code-like and must not enter asset triggers.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or len(text) > 96:
        return False
    return bool(_CALL_FAMILY_CHAIN_RE.fullmatch(text))


def safe_literal_summary(literals: Any) -> tuple[dict[str, Any], list[str]]:
    """Return only standard parameter keys and non-sensitive crypto literals."""
    if not isinstance(literals, dict):
        return {}, []
    values: dict[str, Any] = {}
    keys: list[str] = []
    for key, value in literals.items():
        key_text = str(key)
        if key_text not in _STANDARD_LITERAL_KEYS:
            continue
        keys.append(key_text)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            values[key_text] = value
        elif isinstance(value, str):
            clean = value.strip()
            if clean.isdigit() and len(clean) <= 6:
                values[key_text] = int(clean)
            elif len(clean) <= 64 and _CRYPTO_LITERAL_RE.fullmatch(clean):
                values[key_text] = clean
    return values, sorted(set(keys))


def _safe_text(value: str, *, max_len: int = 800,
               strict_slash: bool = False) -> bool:
    """Allow algorithm transformations while rejecting source paths/secrets."""
    if not isinstance(value, str) or len(value) > max_len or not value.strip():
        return False
    if (_REPO_ID_RE.search(value) or _TICKET_ID_RE.search(value)
            or _WINDOWS_PATH_RE.search(value) or _URI_RE.search(value)):
        return False
    if "\\" in value or _TRAVERSAL_RE.search(value):
        return False
    low = value.lower()
    if any(token in low for token in _FORBIDDEN_TEXT):
        return False
    if _PATH_EXT_RE.search(value):
        return False
    for raw_token in _SLASH_TOKEN_RE.findall(value):
        token = raw_token.rstrip(".,;:!?)]}'\"")
        if _SAFE_TRANSFORMATION_RE.fullmatch(token):
            continue
        segments = [part for part in token.split("/") if part]
        if (strict_slash or len(segments) > 2
                or any(part in {".", ".."} for part in segments)
                or any(part.lower() in _PATH_DIR_SEGMENTS for part in segments)
                or any("_" in part for part in segments)
                or ("." in token and not token.startswith("."))):
            return False
    # Reject absolute or parent-relative paths even when they lack an extension.
    if re.search(r"(^|[\s'\"`(\[])(?:/|\./|\.\./)", value):
        return False
    return True


def _walk_strings(value: Any, path: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from _walk_strings(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_strings(child, f"{path}[{index}]")


def _safe_strings(value: Any, path: str, *, strict_slash: bool = False) -> list[str]:
    errors: list[str] = []
    for item_path, text in _walk_strings(value, path):
        if not _safe_text(text, strict_slash=strict_slash):
            errors.append(f"unsafe text:{item_path}")
    return errors


def ticket_features(ticket: dict[str, Any]) -> dict[str, Any]:
    """Extract only structural features allowed as asset triggers."""
    candidate = ticket.get("candidate") or {}
    if not isinstance(candidate, dict):
        candidate = {}
    call = _normalize_call_family(candidate.get("call"))
    if not is_valid_call_family(call):
        call = ""
    primitive = str(candidate.get("primitive") or "")
    literals = candidate.get("literal_params") or {}
    safe_values, literal_keys = safe_literal_summary(literals)
    api_tokens = sorted(set(
        _tokenize(call) + _tokenize(primitive) + _tokenize(literal_keys)
        + _tokenize(list(safe_values.values()))
    ))
    return {
        "language": _norm(ticket.get("language")),
        "call_family": _norm(call),
        "source_rule_id": _norm(ticket.get("source_rule_id")),
        "primitive_hint": _norm(primitive),
        "difficulty": str(ticket.get("difficulty") or ""),
        "l4": _is_l4(ticket),
        "l4_subtype": _norm(ticket.get("l4_subtype")),
        "api_tokens": api_tokens,
        "evidence_signals": [],
    }


_FAILURE_CARD_TOP_KEYS = {
    "card_id", "batch", "source_model_role", "structural",
    "predicted", "target", "feedback",
}
_FAILURE_CARD_STRUCTURAL_KEYS = {
    "language", "difficulty", "l4", "l4_subtype", "source_rule_id",
    "primitive_hint", "call_family", "api_tokens", "literal_params",
    "literal_param_keys", "unresolved_slots", "evidence_signals",
}
_FAILURE_CARD_PREDICTED_KEYS = {
    "primitive", "mode", "curve", "key_size", "usage",
}
_FAILURE_CARD_TARGET_KEYS = {
    "fact_status", "primitive", "mode_or_curve", "key_size", "usage_context",
}
_FAILURE_CARD_FEEDBACK_KEYS = {
    "failure_kinds", "failure_keys", "crypto_mismatch_fields",
    "gap_fields", "gap_types", "resolution_status",
    "usage_resolution_method", "rounds", "tool_calls", "tools_used",
    "crypto_fix_rules",
}
_FAILURE_CARD_PRIVATE_KEYS = {
    "repo", "repo_id", "repo_ids", "repository", "repositories",
    "file", "file_path", "filename", "path", "ticket_id", "ticket_ids",
    "evidence", "raw_code", "source_code", "source_text", "quote",
    "commit", "url", "uri", "code", "domain", "domain_whitelist",
}


def privacy_scan_failure_cards(cards: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Validate that failure cards are safe to send to an external teacher.

    The scan is deliberately stricter than the local failure-card builder: it
    whitelists the known de-identified card schema and rejects private keys,
    paths, URLs, ticket/repository identifiers, and unsafe source text.
    """
    rows = list(cards)
    violations: list[dict[str, Any]] = []
    strings_checked = 0
    for index, card in enumerate(rows):
        card_errors: list[str] = []
        cid = str(card.get("card_id") or f"row_{index}") if isinstance(card, dict) else f"row_{index}"
        if not isinstance(card, dict):
            violations.append({"card_id": cid, "row": index,
                               "errors": ["card must be an object"]})
            continue
        unknown_top = sorted(set(card) - _FAILURE_CARD_TOP_KEYS)
        if unknown_top:
            card_errors.append(f"unexpected top-level keys: {unknown_top}")
        for key in sorted(set(card) & _FAILURE_CARD_PRIVATE_KEYS):
            card_errors.append(f"private top-level key: {key}")

        nested_specs = (
            ("structural", _FAILURE_CARD_STRUCTURAL_KEYS),
            ("predicted", _FAILURE_CARD_PREDICTED_KEYS),
            ("target", _FAILURE_CARD_TARGET_KEYS),
            ("feedback", _FAILURE_CARD_FEEDBACK_KEYS),
        )
        for field_name, allowed in nested_specs:
            if field_name not in card:
                continue
            value = card.get(field_name)
            if not isinstance(value, dict):
                card_errors.append(f"{field_name} must be an object")
                continue
            unknown = sorted(set(value) - allowed)
            if unknown:
                card_errors.append(f"unexpected {field_name} keys: {unknown}")
            for key in sorted(set(value) & _FAILURE_CARD_PRIVATE_KEYS):
                card_errors.append(f"private {field_name} key: {key}")

        structural = card.get("structural") or {}
        if isinstance(structural, dict):
            literal_params = structural.get("literal_params") or {}
            if not isinstance(literal_params, dict):
                card_errors.append("structural.literal_params must be an object")
            else:
                for key in sorted(set(literal_params) & _FAILURE_CARD_PRIVATE_KEYS):
                    card_errors.append(f"private literal_params key: {key}")

        feedback = card.get("feedback") or {}
        if isinstance(feedback, dict):
            gap_types = feedback.get("gap_types") or {}
            if not isinstance(gap_types, dict):
                card_errors.append("feedback.gap_types must be an object")
            else:
                unknown_gaps = sorted(set(gap_types) - ALLOWED_GAP_FIELDS)
                if unknown_gaps:
                    card_errors.append(f"unexpected gap_types fields: {unknown_gaps}")

        for path, text in _walk_strings(card):
            strings_checked += 1
            if not _safe_text(text, max_len=800, strict_slash=False):
                card_errors.append(f"unsafe string: {path}")
        if card_errors:
            violations.append({"card_id": cid, "row": index,
                               "errors": sorted(set(card_errors))})
    return {
        "cards": len(rows),
        "valid": not violations,
        "strings_checked": strings_checked,
        "violations": violations,
    }


def external_teacher_cards(cards: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a minimized, de-identified projection safe for external prompts."""
    rows = list(cards)
    scan = privacy_scan_failure_cards(rows)
    if not scan["valid"]:
        raise ValueError(
            f"failure cards failed privacy scan: {len(scan['violations'])} violations")

    def pick(source: Any, allowed: set[str]) -> dict[str, Any]:
        if not isinstance(source, dict):
            return {}
        return {key: copy.deepcopy(source[key]) for key in sorted(allowed)
                if key in source}

    out: list[dict[str, Any]] = []
    for card in rows:
        structural = pick(card.get("structural"), _FAILURE_CARD_STRUCTURAL_KEYS)
        literal_params = dict(structural.get("literal_params") or {})
        safe_values, safe_keys = safe_literal_summary(literal_params)
        structural["literal_params"] = safe_values
        structural["literal_param_keys"] = safe_keys
        out.append({
            "card_id": str(card.get("card_id") or ""),
            "batch": str(card.get("batch") or ""),
            "source_model_role": str(card.get("source_model_role") or ""),
            "structural": structural,
            "predicted": pick(card.get("predicted"), _FAILURE_CARD_PREDICTED_KEYS),
            "target": pick(card.get("target"), _FAILURE_CARD_TARGET_KEYS),
            "feedback": pick(card.get("feedback"), _FAILURE_CARD_FEEDBACK_KEYS),
        })
    return out


def asset_digest(asset: dict[str, Any]) -> str:
    payload = {key: value for key, value in asset.items() if key != "sha256"}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _validate_trigger_value(key: str, value: Any) -> list[str]:
    errors: list[str] = []
    if key == "l4" and not isinstance(value, bool):
        return ["trigger l4 must be boolean"]
    def _check_call_family(value: Any, path: str) -> None:
        if isinstance(value, str) and not is_valid_call_family(value):
            errors.append(f"malformed code-like call_family:{path}")

    if isinstance(value, dict):
        if not value or any(op not in {"in", "not_in", "contains"} for op in value):
            return [f"unsupported trigger operator:{key}"]
        for op, operand in value.items():
            operands = operand if isinstance(operand, list) else [operand]
            if len(operands) > 32:
                errors.append(f"trigger list too long:{key}.{op}")
            for item in operands:
                if not isinstance(item, (str, int, float, bool)):
                    errors.append(f"unsupported trigger operand:{key}.{op}")
                elif isinstance(item, str):
                    errors.extend(_safe_strings(
                        item, f"when.{key}.{op}", strict_slash=True))
                    if key == "call_family":
                        _check_call_family(item, f"when.{key}.{op}")
        return errors
    if isinstance(value, list):
        if not value or len(value) > 32:
            errors.append(f"trigger list must contain 1..32 items:{key}")
        for index, item in enumerate(value):
            if not isinstance(item, (str, int, float, bool)):
                errors.append(f"unsupported trigger list item:{key}[{index}]")
            elif isinstance(item, str):
                errors.extend(_safe_strings(
                    item, f"when.{key}[{index}]", strict_slash=True))
                if key == "call_family":
                    _check_call_family(item, f"when.{key}[{index}]")
        return errors
    if isinstance(value, str):
        if not value.strip():
            errors.append(f"empty trigger value:{key}")
        errors.extend(_safe_strings(value, f"when.{key}", strict_slash=True))
        if key == "call_family":
            _check_call_family(value, f"when.{key}")
        return errors
    if not isinstance(value, (bool, int, float)):
        errors.append(f"unsupported trigger value:{key}")
    return errors


def _validate_when(when: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(when, dict) or not when:
        return ["when must be a non-empty object"]
    if len(when) > 8:
        errors.append("when has too many trigger keys")
    for key, value in when.items():
        if key in FORBIDDEN_TRIGGER_KEYS:
            errors.append(f"forbidden trigger key:{key}")
        elif key not in ALLOWED_TRIGGER_KEYS:
            errors.append(f"unknown trigger key:{key}")
        errors.extend(_validate_trigger_value(str(key), value))
    return errors


def _validate_placeholder_value(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    if not _safe_text(value, max_len=240, strict_slash=True):
        return False
    # Only known placeholders may use braces.
    placeholders = re.findall(r"\{[^{}]+\}", value)
    for placeholder in placeholders:
        if placeholder not in PLACEHOLDERS:
            return False
    remainder = re.sub(r"\{[^{}]+\}", "", value)
    return "{" not in remainder and "}" not in remainder


def _validate_tool_args(tool: str, args: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(args, dict):
        return ["args_template must be an object"]
    allowed = ALLOWED_TOOL_ARG_KEYS.get(tool, set())
    for key, value in args.items():
        if key not in allowed:
            errors.append(f"arg not allowed for {tool}:{key}")
            continue
        if key in {"file", "from_file"}:
            if value != "{ticket.file}":
                errors.append(f"{key} must use {{ticket.file}}")
            continue
        if key == "line":
            if value != "{ticket.line}":
                errors.append("line must use {ticket.line}")
            continue
        if key in {"radius", "max_hits"}:
            if not isinstance(value, int) or isinstance(value, bool):
                errors.append(f"{key} must be an integer")
            elif key == "radius" and not 1 <= value <= 60:
                errors.append("radius must be in [1, 60]")
            elif key == "max_hits" and not 1 <= value <= 20:
                errors.append("max_hits must be in [1, 20]")
            continue
        if not _validate_placeholder_value(value):
            errors.append(f"unsafe or unsupported arg template:{key}")
            continue
        if isinstance(value, str) and "{" not in value:
            if key in {"pattern", "key_pattern"}:
                if len(value) > 200:
                    errors.append(f"{key} too long")
                try:
                    re.compile(value)
                except re.error:
                    errors.append(f"invalid regex:{key}")
            elif key == "glob" and ("/" in value or "\\" in value):
                errors.append("glob must not contain directories")
            elif key == "symbol" and len(value) > 120:
                errors.append("symbol too long")
    return errors


def _validate_action(asset_type: str, action: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(action, dict):
        return ["action must be an object"]
    if asset_type == "evidence_hint":
        allowed_keys = {"guidance", "checklist", "avoid"}
        for key in action:
            if key not in allowed_keys:
                errors.append(f"evidence_hint action key not allowed:{key}")
        guidance = action.get("guidance")
        if not isinstance(guidance, str) or not _safe_text(guidance):
            errors.append("evidence_hint guidance must be a safe non-empty string")
        for key in ("checklist", "avoid"):
            value = action.get(key, [])
            if not isinstance(value, list) or len(value) > 8:
                errors.append(f"{key} must be a list of at most 8 items")
                continue
            for item in value:
                if not isinstance(item, str) or not _safe_text(item, max_len=240):
                    errors.append(f"unsafe {key} item")
    elif asset_type == "tool_route":
        allowed_keys = {
            "tool", "when_gap", "args_template", "expected_support",
            "allow_pre_abstain", "allow_pre_resolution",
        }
        for key in action:
            if key not in allowed_keys:
                errors.append(f"tool_route action key not allowed:{key}")
        tool = action.get("tool")
        if tool not in ALLOWED_TOOLS:
            errors.append(f"tool must be one of {sorted(ALLOWED_TOOLS)}")
        when_gap = action.get("when_gap")
        gaps = when_gap if isinstance(when_gap, list) else [when_gap]
        if not gaps or any(gap not in ALLOWED_GAP_FIELDS for gap in gaps):
            errors.append(f"when_gap must use {sorted(ALLOWED_GAP_FIELDS)}")
        errors.extend(_validate_tool_args(str(tool or ""), action.get("args_template", {})))
        supports = action.get("expected_support", [])
        if not isinstance(supports, list) or any(s not in ALLOWED_SUPPORTS for s in supports):
            errors.append(f"expected_support must use {sorted(ALLOWED_SUPPORTS)}")
        if "allow_pre_abstain" in action and not isinstance(
                action.get("allow_pre_abstain"), bool):
            errors.append("allow_pre_abstain must be boolean")
        if "allow_pre_resolution" in action and not isinstance(
                action.get("allow_pre_resolution"), bool):
            errors.append("allow_pre_resolution must be boolean")
    else:
        errors.append(f"unsupported asset_type:{asset_type}")
    return errors


def _validate_mapping(mapping: Any, path: str) -> list[str]:
    if not isinstance(mapping, dict):
        return [f"{path} must be an object"]
    errors: list[str] = []
    for key, value in mapping.items():
        if str(key).lower() in _FORBIDDEN_PAYLOAD_KEYS:
            errors.append(f"forbidden key:{path}.{key}")
    errors.extend(_safe_strings(mapping, path))
    return errors


def validate_asset(asset: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(asset, dict):
        return ["asset must be an object"]
    for key in ("asset_id", "version", "asset_type", "title", "when", "action", "status"):
        if key not in asset:
            errors.append(f"missing:{key}")
    if errors:
        return errors
    if not isinstance(asset.get("asset_id"), str) or not asset["asset_id"].startswith("exp_"):
        errors.append("asset_id must start with exp_")
    try:
        if int(asset.get("version")) < 1:
            errors.append("version must be >= 1")
    except (TypeError, ValueError):
        errors.append("version must be an integer")
    if asset.get("asset_type") not in ASSET_TYPES:
        errors.append(f"asset_type must be one of {ASSET_TYPES}")
    if asset.get("status") not in ASSET_STATUSES:
        errors.append(f"status must be one of {ASSET_STATUSES}")
    title = asset.get("title")
    if not isinstance(title, str) or not _safe_text(title, max_len=240):
        errors.append("title must be a safe non-empty string")
    errors.extend(_validate_when(asset.get("when")))
    errors.extend(_validate_action(str(asset.get("asset_type") or ""), asset.get("action")))
    errors.extend(_validate_mapping(asset.get("provenance", {}), "provenance"))
    errors.extend(_validate_mapping(asset.get("validation", {}), "validation"))
    tags = asset.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 16:
        errors.append("tags must be a list of at most 16 strings")
    else:
        for index, tag in enumerate(tags):
            if not isinstance(tag, str) or not _safe_text(tag, max_len=64):
                errors.append(f"unsafe tag:{index}")
    rationale = asset.get("rationale", "")
    if not isinstance(rationale, str) or (rationale and not _safe_text(rationale)):
        errors.append("rationale must be a safe string")
    parent_id = asset.get("parent_id")
    if parent_id is not None and (not isinstance(parent_id, str)
                                  or not parent_id.startswith("exp_")):
        errors.append("parent_id must be an exp_ id or null")
    if "sha256" in asset:
        digest = asset.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            errors.append("sha256 must be a 64-char hex digest")
        elif digest != asset_digest(asset):
            errors.append("sha256 does not match asset content")
    return errors


_UNSAFE_EVIDENCE_PATTERNS = (
    (
        "assume_library_default",
        re.compile(r"\bassume\s+(?:the\s+)?(?:library\s+)?default\b", re.I),
    ),
    (
        "assume_default_algorithm",
        re.compile(r"\bassume\b.{0,30}\b(?:default|HS256|HS384|HS512)\b", re.I),
    ),
    (
        "guess_value",
        re.compile(r"\bguess\b", re.I),
    ),
    (
        "without_evidence",
        re.compile(r"\bwithout\s+(?:source\s+)?evidence\b", re.I),
    ),
    (
        "no_need_to_verify",
        re.compile(r"\bno\s+need\s+to\s+(?:verify|confirm|check)\b", re.I),
    ),
    (
        "key_size_from_hash",
        re.compile(
            r"\bkey[_\s-]*size\b.{0,60}\b(?:based\s+on|from)\s+"
            r"(?:the\s+)?hash", re.I),
    ),
    (
        "key_size_hash_length_list",
        re.compile(
            r"\bkey[_\s-]*size\s+(?:to|is|=)\s*(?:128|192|256|384|512)\b"
            r".{0,80}\b(?:128|192|256|384|512)\b", re.I),
    ),
    (
        "hash_bits_as_key_size",
        re.compile(
            r"\b(?:128|192|256|384|512)\s*bits?\s+(?:for|based\s+on)\s+sha", re.I),
    ),
    (
        "map_hash_to_key_size",
        re.compile(
            r"\b(?:map|derive|convert|set)\b.{0,80}"
            r"\b(?:sha[-_ ]?(?:1|256|384|512)|hash(?:\s+suffix)?)\b"
            r".{0,80}\bkey[_\s-]*size\b", re.I),
    ),
)


def evidence_policy_violations(asset: dict[str, Any]) -> list[str]:
    """Flag affirmative guidance that tells the model to guess without evidence.

    This is deliberately separate from schema validation: numeric trial gates
    must not promote an evidence hint that contradicts the audit contract
    ("hints are not source evidence; verify every claim").
    """
    if not isinstance(asset, dict) or asset.get("asset_type") != "evidence_hint":
        return []
    action = asset.get("action") or {}
    violations: set[str] = set()

    def scan_text(text: Any, field_name: str) -> None:
        if not isinstance(text, str) or not text.strip():
            return
        for code, pattern in _UNSAFE_EVIDENCE_PATTERNS:
            for match in pattern.finditer(text):
                prefix = text[max(0, match.start() - 20):match.start()]
                if re.search(
                        r"\b(?:do\s+not|don't|never|avoid|not)\s*$",
                        prefix, re.I):
                    continue
                violations.add(f"{code}:{field_name}")

    scan_text(action.get("guidance"), "guidance")
    checklist = action.get("checklist") or []
    if isinstance(checklist, list):
        for item in checklist:
            scan_text(item, "checklist")

    # The avoid list normally contains prohibitions, but a model can accidentally
    # put an unsafe affirmative instruction there (e.g. "avoid abstaining when a
    # default is implied"). Catch that specific pattern as well.
    avoid = action.get("avoid") or []
    if isinstance(avoid, list):
        for item in avoid:
            if isinstance(item, str) and re.search(
                    r"\babstain(?:ing)?\s+when.{0,80}\bdefault\b",
                    item, re.I):
                violations.add("avoid_abstain_on_default:avoid")
    return sorted(violations)


def make_asset(
    *,
    asset_type: str,
    title: str,
    when: dict[str, Any],
    action: dict[str, Any],
    tags: Iterable[str] | None = None,
    rationale: str = "",
    provenance: dict[str, Any] | None = None,
    validation: dict[str, Any] | None = None,
    status: str = "candidate",
    version: int = 1,
    generation: int = 0,
    parent_id: str | None = None,
    asset_id: str | None = None,
) -> dict[str, Any]:
    asset = {
        "asset_id": asset_id or "",
        "version": int(version),
        "generation": int(generation),
        "parent_id": parent_id,
        "asset_type": asset_type,
        "title": str(title),
        "when": dict(when or {}),
        "action": dict(action or {}),
        "tags": list(tags or []),
        "rationale": str(rationale),
        "provenance": dict(provenance or {}),
        "validation": dict(validation or {}),
        "status": status,
    }
    if not asset["asset_id"]:
        raw = _canonical({k: asset[k] for k in
                          ("asset_type", "title", "when", "action", "parent_id")})
        asset["asset_id"] = "exp_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    errors = validate_asset(asset)
    if errors:
        raise ValueError("; ".join(errors))
    asset["sha256"] = asset_digest(asset)
    return asset


def rehash_asset(asset: dict[str, Any]) -> dict[str, Any]:
    row = dict(asset)
    row.pop("sha256", None)
    errors = validate_asset(row)
    if errors:
        raise ValueError("; ".join(errors))
    row["sha256"] = asset_digest(row)
    return row


def condition_matches(when: dict[str, Any], features: dict[str, Any]) -> bool:
    for key, expected in (when or {}).items():
        actual = features.get(key)
        if isinstance(expected, dict):
            if not any(op in expected for op in ("in", "not_in", "contains")):
                return False
            if "in" in expected:
                allowed = expected["in"] if isinstance(expected["in"], list) else [expected["in"]]
                if not any(_norm(actual) == _norm(item) for item in allowed):
                    return False
            if "not_in" in expected:
                denied = expected["not_in"] if isinstance(expected["not_in"], list) else [expected["not_in"]]
                if any(_norm(actual) == _norm(item) for item in denied):
                    return False
            if "contains" in expected:
                needle = expected["contains"]
                needles = needle if isinstance(needle, list) else [needle]
                for item in needles:
                    if isinstance(actual, list):
                        if not any(_norm(item) == _norm(x) for x in actual):
                            return False
                    elif actual is None or str(item).lower() not in str(actual).lower():
                        return False
            continue
        if isinstance(actual, list):
            if isinstance(expected, list):
                if not any(_norm(item) in {_norm(x) for x in actual} for item in expected):
                    return False
            elif _norm(expected) not in {_norm(x) for x in actual}:
                return False
        elif isinstance(expected, list):
            if _norm(actual) not in {_norm(x) for x in expected}:
                return False
        elif _norm(actual) != _norm(expected):
            return False
    return True


def _feature_tokens(features: dict[str, Any]) -> set[str]:
    parts: list[Any] = [
        features.get("language"), features.get("call_family"),
        features.get("source_rule_id"), features.get("primitive_hint"),
        features.get("api_tokens") or [],
    ]
    return set(_tokenize(parts))


def _relevance(asset: dict[str, Any], features: dict[str, Any]) -> float:
    query = _feature_tokens(features)
    action = asset.get("action") or {}
    doc_parts: list[Any] = [
        asset.get("title"), asset.get("tags") or [], asset.get("rationale"),
        action.get("guidance"), action.get("checklist") or [],
        action.get("tool"), action.get("expected_support") or [],
    ]
    doc = set(_tokenize(doc_parts))
    if not query or not doc:
        return 0.0
    return round(len(query & doc) / max(1, len(query | doc)), 4)


_TWO_STAGE_ANCHOR_FIELDS = (
    "call_family", "source_rule_id", "primitive_hint", "api_tokens",
    "evidence_signals",
)
_GENERIC_RECALL_TOKENS = {
    "encode", "decode", "generate", "get", "set", "new", "create",
    "run", "process", "instance", "builder", "parser",
    # Trigger field names and generic crypto vocabulary must never serve as
    # the sole two-stage anchor; specific algorithms/APIs still do.
    "algorithm", "alg", "cipher", "mode", "padding", "transformation",
    "transform", "curve", "hash", "digest", "digestmod", "key", "keysize",
    "key_size", "key_bits", "bits", "length", "salt", "message", "data",
    "value", "values", "type", "default", "backend", "default_backend",
    "pack", "struct", "unknown", "none", "null", "na", "usage", "role",
    "primitive", "field", "fields", "param", "params", "parameter",
    "parameter_set", "size", "block", "stream", "encrypt", "decrypt",
    "sign", "verify", "private", "public", "secret", "token", "context",
    "config", "setting", "settings", "option", "options", "scheme",
    "method", "call", "callsite", "hint", "evidence", "source", "rule",
    "source_rule_id", "api", "tokens", "evidence_signals", "difficulty",
    "l4", "subtype", "language", "kdf", "derive", "derivation", "sha",
}
_PRIMITIVE_TOKEN_ALIASES = {
    "hmac": "hmac", "hs1": "hmac", "hs256": "hmac", "hs384": "hmac",
    "hs512": "hmac", "rsa": "rsa", "rs256": "rsa", "rs384": "rsa",
    "rs512": "rsa", "ps256": "rsa", "ps384": "rsa", "ps512": "rsa",
    "ecdsa": "ecdsa", "es256": "ecdsa", "es384": "ecdsa",
    "es512": "ecdsa", "ecdh": "ecdh", "ed25519": "ed25519",
    "ed448": "ed448", "x25519": "x25519", "aes": "aes", "dsa": "dsa",
    "dh": "dh", "md5": "md5", "sha1": "sha1", "sha224": "sha224",
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
    "sha3": "sha3",
    # KDF / password-hash / stream-cipher families and common API spellings.
    "hkdf": "hkdf", "hkdfexpand": "hkdf", "hkdfextract": "hkdf",
    "pbkdf2": "pbkdf2", "pbkdf2hmac": "pbkdf2", "pbkdf2_hmac": "pbkdf2",
    "argon2": "argon2", "argon2id": "argon2", "argon2i": "argon2",
    "argon2d": "argon2", "argon2bytesgenerator": "argon2",
    "chacha": "chacha20", "chacha20": "chacha20",
    "chacha20poly1305": "chacha20", "chacha7539": "chacha20",
    "concatkdf": "concatkdf", "concatkdfhmac": "concatkdf",
    "bcrypt": "bcrypt", "scrypt": "scrypt",
}
_TWO_STAGE_FIELD_WEIGHTS = {
    "call_family": 0.28,
    "primitive_hint": 0.22,
    "api_tokens": 0.18,
    "source_rule_id": 0.10,
    "language": 0.10,
    "l4": 0.04,
    "l4_subtype": 0.03,
    "evidence_signals": 0.03,
    "difficulty": 0.02,
}
_TWO_STAGE_PRIMITIVE_PATTERNS = (
    ("hmac", r"\b(?:hmac|hs(?:1|256|384|512))\b"),
    ("rsa", r"\b(?:rsa|rs(?:256|384|512)|ps(?:256|384|512))\b"),
    ("ecdsa", r"\b(?:ecdsa|es(?:256|384|512))\b"),
    ("ecdh", r"\becdh\b"),
    ("ed25519", r"\bed25519\b"),
    ("ed448", r"\bed448\b"),
    ("x25519", r"\bx25519\b"),
    ("aes", r"\baes\b"),
    ("dsa", r"\bdsa\b"),
    ("dh", r"\bdh\b"),
    ("md5", r"\bmd5\b"),
    ("sha1", r"\bsha[-_ ]?1\b"),
    ("sha224", r"\bsha[-_ ]?224\b"),
    ("sha256", r"\bsha[-_ ]?256\b"),
    ("sha384", r"\bsha[-_ ]?384\b"),
    ("sha512", r"\bsha[-_ ]?512\b"),
    ("sha3", r"\bsha[-_ ]?3\b"),
    ("hkdf", r"\bhkdf\b"),
    ("pbkdf2", r"\bpbkdf2(?:[-_ ]?hmac)?\b"),
    ("argon2", r"\bargon2(?:id|i|d|bytesgenerator)?\b"),
    ("chacha20", r"\bchacha(?:20|7539)(?:[-_ ]?poly1305)?\b"),
    ("concatkdf", r"\bconcat[-_ ]?kdf\b"),
    ("bcrypt", r"\bbcrypt\b"),
    ("scrypt", r"\bscrypt\b"),
    ("mlkem", r"\bml[-_ ]?kem\b"),
    ("mldsa", r"\bml[-_ ]?dsa\b"),
    ("slhdsa", r"\bslh[-_ ]?dsa\b"),
)


def _is_unknown_primitive(value: Any) -> bool:
    return _norm(value) in {"", "unknown", "none", "null", "n/a", "na"}


def _primitive_tokens_from_text(value: Any) -> set[str]:
    if value is None:
        return set()
    parts = value if isinstance(value, (list, tuple, set)) else [value]
    found: set[str] = set()
    for part in parts:
        text = str(part or "").lower()
        if not text:
            continue
        for token in _tokenize(text):
            canonical = _PRIMITIVE_TOKEN_ALIASES.get(token)
            if canonical:
                found.add(canonical)
        for canonical, pattern in _TWO_STAGE_PRIMITIVE_PATTERNS:
            if re.search(pattern, text, re.I):
                found.add(canonical)
    return _drop_generic_dsa_variant_tokens(found)


def _drop_generic_dsa_variant_tokens(tokens: set[str]) -> set[str]:
    """Keep ML-DSA and SLH-DSA distinct from each other and from generic DSA.

    ``ml-dsa`` and ``slh-dsa`` both tokenize to ``dsa`` in addition to their
    variant token, which would otherwise let an ML-DSA trigger satisfy a
    concrete-primitive check on an SLH-DSA ticket (and vice versa).
    """
    if tokens & {"mldsa", "slhdsa"}:
        return tokens - {"dsa"}
    return tokens


def _asset_primitive_tokens(asset: dict[str, Any]) -> set[str]:
    action = asset.get("action") or {}
    when = asset.get("when") or {}
    parts: list[Any] = [
        when.get("primitive_hint"), asset.get("title"), asset.get("tags"),
        asset.get("rationale"), action.get("guidance"),
        action.get("checklist"),
    ]
    found: set[str] = set()
    for part in parts:
        found |= _primitive_tokens_from_text(part)
    # A wildcard primitive_hint is not a concrete primitive; metadata may still
    # identify the family (e.g. HMAC in the title/tags).
    return _drop_generic_dsa_variant_tokens(found)


def _ticket_primitive_tokens(features: dict[str, Any]) -> set[str]:
    return _drop_generic_dsa_variant_tokens(_primitive_tokens_from_text([
        features.get("primitive_hint"), features.get("api_tokens"),
        features.get("call_family"), features.get("source_rule_id"),
    ]))


def _semantic_tokens(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, dict):
        out: set[str] = set()
        for op in ("in", "contains"):
            if op in value:
                out |= _semantic_tokens(value[op])
        return out
    if isinstance(value, (list, tuple, set)):
        out = set()
        for item in value:
            out |= _semantic_tokens(item)
        return out
    out = set()
    for token in _tokenize(str(value)):
        canonical = _PRIMITIVE_TOKEN_ALIASES.get(token, token)
        if canonical not in _GENERIC_RECALL_TOKENS:
            out.add(canonical)
    return out


def _asset_domain_tokens(asset: dict[str, Any]) -> set[str]:
    when = asset.get("when") or {}
    out: set[str] = set()
    for field in ("call_family", "source_rule_id", "api_tokens",
                  "evidence_signals"):
        if field in when:
            out |= _semantic_tokens(when.get(field))
    if "primitive_hint" in when:
        values = ([when["primitive_hint"]]
                  if not isinstance(when["primitive_hint"], (list, tuple, set, dict))
                  else _flatten_trigger_values(when["primitive_hint"]))
        for value in values:
            if not _is_unknown_primitive(value):
                out |= _semantic_tokens(value)
                out |= _primitive_tokens_from_text(value)
    return out


def _flatten_trigger_values(value: Any) -> list[Any]:
    if isinstance(value, dict):
        out: list[Any] = []
        for op in ("in", "contains"):
            if op in value:
                out.extend(_flatten_trigger_values(value[op]))
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            out.extend(_flatten_trigger_values(item))
        return out
    return [value]


def _ticket_domain_tokens(features: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for field in ("call_family", "source_rule_id", "api_tokens",
                  "evidence_signals", "primitive_hint"):
        value = features.get(field)
        if field == "primitive_hint" and _is_unknown_primitive(value):
            continue
        out |= _semantic_tokens(value)
    out |= _ticket_primitive_tokens(features)
    return out


def _two_stage_anchor_present(
    when: dict[str, Any], features: dict[str, Any],
    asset_tokens: set[str], ticket_tokens: set[str],
) -> bool:
    anchor_fields = [field for field in _TWO_STAGE_ANCHOR_FIELDS if field in when]
    if not anchor_fields:
        # Assets with only soft context (e.g. language) retain strict matching.
        return condition_matches(when, features)
    if asset_tokens & ticket_tokens:
        return True
    for field in ("call_family", "source_rule_id"):
        if field in when and condition_matches({field: when[field]}, features):
            return True
    if "primitive_hint" in when:
        concrete = [value for value in _flatten_trigger_values(when["primitive_hint"])
                    if not _is_unknown_primitive(value)]
        if concrete and condition_matches(
                {"primitive_hint": when["primitive_hint"]}, features):
            return True
    return False


def _two_stage_field_score(
    field: str, expected: Any, features: dict[str, Any],
) -> float:
    matched = condition_matches({field: expected}, features)
    if field in {"call_family", "source_rule_id"}:
        if matched:
            return 1.0
        expected_tokens = _semantic_tokens(expected)
        actual_tokens = _semantic_tokens(features.get(field))
        if expected_tokens and actual_tokens:
            return round(0.65 * len(expected_tokens & actual_tokens)
                         / max(1, len(expected_tokens)), 4)
        return 0.0
    if field == "language":
        return 1.0 if matched else 0.0
    if field in {"l4", "l4_subtype", "difficulty"}:
        return 1.0 if matched else 0.3
    if field == "primitive_hint":
        values = _flatten_trigger_values(expected)
        if matched:
            return 0.35 if all(_is_unknown_primitive(v) for v in values) else 1.0
        if any(_is_unknown_primitive(v) for v in values) or _is_unknown_primitive(
                features.get("primitive_hint")):
            return 0.2
        return 0.0
    if field in {"api_tokens", "evidence_signals"}:
        if matched:
            return 1.0
        expected_tokens = _semantic_tokens(expected)
        actual_tokens = _semantic_tokens(features.get(field))
        if expected_tokens and actual_tokens:
            return round(0.5 * len(expected_tokens & actual_tokens)
                         / max(1, len(expected_tokens)), 4)
        return 0.0
    return 1.0 if matched else 0.0


def _two_stage_semantic_score(
    asset: dict[str, Any], features: dict[str, Any],
) -> tuple[float, list[str], list[str], list[str]]:
    when = asset.get("when") or {}
    asset_primitive = _asset_primitive_tokens(asset)
    ticket_primitive = _ticket_primitive_tokens(features)
    # A concrete-primitive asset must never be recalled onto a ticket whose
    # primitive is unknown or belongs to a different family just because a
    # generic call_family/language token (for example Java getInstance) agrees.
    if asset_primitive and (
            not ticket_primitive or not (asset_primitive & ticket_primitive)):
        return -1.0, [], sorted(when), []
    asset_tokens = _asset_domain_tokens(asset)
    ticket_tokens = _ticket_domain_tokens(features)
    if not _two_stage_anchor_present(when, features, asset_tokens, ticket_tokens):
        return -1.0, [], sorted(when), []
    matched_keys: list[str] = []
    mismatched_keys: list[str] = []
    weighted = 0.0
    total_weight = 0.0
    for field, expected in when.items():
        weight = _TWO_STAGE_FIELD_WEIGHTS.get(field, 0.05)
        weighted += weight * _two_stage_field_score(field, expected, features)
        total_weight += weight
        if condition_matches({field: expected}, features):
            matched_keys.append(field)
        else:
            mismatched_keys.append(field)
    semantic_score = weighted / max(0.0001, total_weight)
    return round(semantic_score, 4), sorted(matched_keys), sorted(mismatched_keys), sorted(
        asset_tokens & ticket_tokens)


def _latest_active_assets(assets: Iterable[dict[str, Any]],
                          allowed_status: set[str]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for asset in assets:
        if asset.get("status") not in allowed_status:
            continue
        aid = str(asset.get("asset_id") or "")
        old = by_id.get(aid)
        if old is None or int(asset.get("version") or 0) >= int(old.get("version") or 0):
            by_id[aid] = asset
    return list(by_id.values())


TWO_STAGE_EXACT_LANGUAGE = "two_stage_exact_language"
SUPPORTED_RETRIEVAL_MODES = {"strict", "two_stage", TWO_STAGE_EXACT_LANGUAGE}
ROUTE_STRUCTURAL_TRIGGER_KEYS = ("language", "l4", "call_family", "primitive_hint")


def tool_route_trigger_matches(hint: dict[str, Any], ticket: Any) -> bool:
    """Whether a route's concrete structural triggers match the ticket.

    Retrieved payloads carry ``mismatched_keys`` from two-stage scoring; raw
    asset dictionaries carry their full ``when`` block.  Both forms are
    supported so runtime hooks and offline preflight use one rule.
    """
    when = hint.get("when")
    if isinstance(when, dict):
        features = ticket_features(ticket)
        for key in ROUTE_STRUCTURAL_TRIGGER_KEYS:
            if key in when and not condition_matches({key: when[key]}, features):
                return False
        return True
    mismatched = hint.get("mismatched_keys")
    if mismatched is not None:
        return not any(
            key in ROUTE_STRUCTURAL_TRIGGER_KEYS for key in mismatched)
    return True


def tool_route_has_trigger_key(hint: dict[str, Any], key: str) -> bool:
    """Whether a route declared (and matched) a trigger key such as primitive_hint."""
    when = hint.get("when")
    if isinstance(when, dict):
        return key in when
    matched = hint.get("matched_keys")
    if matched is not None:
        return key in matched
    return False


def retrieve_assets(assets: Iterable[dict[str, Any]], features: dict[str, Any],
                    *, top_k: int = 3,
                    statuses: Iterable[str] = ("kept", "passed"),
                    retrieval_mode: str = "strict") -> list[dict[str, Any]]:
    if retrieval_mode not in SUPPORTED_RETRIEVAL_MODES:
        raise ValueError(f"unsupported retrieval_mode: {retrieval_mode!r}")
    allowed_status = set(statuses)
    ranked: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for asset in _latest_active_assets(assets, allowed_status):
        when = asset.get("when") or {}
        specificity = len(when)
        relevance = _relevance(asset, features)
        try:
            reliability = float((asset.get("validation") or {}).get("success_rate", 0.5))
        except (TypeError, ValueError):
            reliability = 0.5
        if retrieval_mode == "strict":
            if not condition_matches(when, features):
                continue
            score = round(
                0.5 * min(1.0, specificity / 4.0)
                + 0.3 * relevance + 0.2 * reliability, 4)
            extra: dict[str, Any] = {}
        else:
            # Tool routes are language-specific execution templates (their
            # placeholder tool calls and trained shapes come from one
            # language). Keep language as a soft recall signal for evidence
            # hints, but require an exact language match for tool_route so a
            # Java route cannot fire on a Python ticket (or vice versa).
            exact_language = retrieval_mode == TWO_STAGE_EXACT_LANGUAGE
            if asset.get("asset_type") == "tool_route" or exact_language:
                when_language = when.get("language")
                if (when_language is not None
                        and not condition_matches(
                            {"language": when_language}, features)):
                    continue
            semantic_score, matched_keys, mismatched_keys, matched_tokens = (
                _two_stage_semantic_score(asset, features))
            if semantic_score < 0:
                continue
            score = round(
                0.65 * semantic_score
                + 0.15 * min(1.0, specificity / 4.0)
                + 0.10 * relevance + 0.10 * reliability, 4)
            extra = {
                "retrieval_mode": retrieval_mode,
                "semantic_score": semantic_score,
                "matched_keys": matched_keys,
                "mismatched_keys": mismatched_keys,
                "matched_tokens": matched_tokens,
            }
        ranked.append((
            (score, specificity, relevance, reliability, str(asset.get("asset_id") or "")),
            {
                "asset_id": asset.get("asset_id"),
                "asset_type": asset.get("asset_type"),
                "title": asset.get("title"),
                "action": asset.get("action") or {},
                "tags": asset.get("tags") or [],
                "retrieval_score": score,
                "matched_keys": sorted(when.keys()),
                **extra,
            },
        ))
    ranked.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in ranked[:max(0, int(top_k))]]


_SLOT_GAP_FIELDS = {
    "primitive": {"primitive"},
    "algorithm": {"primitive", "mode"},
    "mode": {"mode"},
    "transformation": {"mode"},
    "digestmod": {"mode"},
    "digest": {"mode"},
    "hash": {"mode"},
    "curve": {"curve"},
    "key_size": {"key_size"},
    "keysize": {"key_size"},
    "key_len": {"key_size"},
    "key_length": {"key_size"},
    "dklen": {"key_size"},
    "length": {"key_size"},
    "usage": {"usage"},
    "usage_role": {"usage"},
    "usage_context": {"usage"},
}


def ticket_missing_fields(ticket: Any) -> set[str]:
    """Infer unresolved crypto fact fields from a ticket's locator metadata.

    Only structural locator signals are used (never repository names, files or
    ticket ids).  This is intentionally conservative: slots that do not map to
    an allowed crypto field (e.g. KDF cost parameters) contribute nothing.
    """
    if isinstance(ticket, dict):
        candidate = ticket.get("candidate") or {}
    else:
        candidate = getattr(ticket, "candidate", None) or {}
    if not isinstance(candidate, dict):
        return set()
    missing: set[str] = set()
    primitive = str(candidate.get("primitive") or "").strip()
    if _is_unknown_primitive(primitive):
        missing.add("primitive")
    for slot in candidate.get("unresolved_slots") or []:
        key = str(slot or "").strip().lower()
        missing |= _SLOT_GAP_FIELDS.get(key, set())
    return missing


def _flagged_route_relevant(action: dict[str, Any],
                            missing_fields: set[str]) -> bool:
    when_gap = action.get("when_gap")
    fields = when_gap if isinstance(when_gap, (list, tuple, set)) else [when_gap]
    return any(str(field) in missing_fields for field in fields)


def render_experience_hints(
    retrieved: Iterable[dict[str, Any]],
    *,
    ticket: Any = None,
) -> list[dict[str, Any]]:
    """Render only guidance/route payloads; provenance and repo details stay out.

    When ``ticket`` is supplied (the S0 runtime path), a flagged pre-abstain or
    pre-resolution tool_route is injected into the system checklist only if its
    ``when_gap`` intersects the ticket's unresolved/missing crypto fields.  The
    route itself remains available to the programmatic hooks regardless.
    """
    out: list[dict[str, Any]] = []
    missing_fields = ticket_missing_fields(ticket) if ticket is not None else None
    for item in retrieved:
        action = item.get("action") or {}
        if item.get("asset_type") == "evidence_hint":
            payload = {
                "id": item.get("asset_id"),
                "type": "evidence_hint",
                "title": item.get("title"),
                "guidance": action.get("guidance"),
                "checklist": list(action.get("checklist") or []),
                "avoid": list(action.get("avoid") or []),
            }
        elif item.get("asset_type") == "tool_route":
            # Two-stage recall is deliberately broader than the historical
            # strict trigger.  Passive routes (no pre-abstain/pre-resolution
            # permission) must remain programmatic gap fallbacks; injecting
            # them into the model checklist can perturb already-supported
            # optional fields even when no route is executed.
            if (item.get("retrieval_mode") in {
                    "two_stage", TWO_STAGE_EXACT_LANGUAGE}
                    and not action.get("allow_pre_abstain")
                    and not action.get("allow_pre_resolution")):
                continue
            flagged = bool(action.get("allow_pre_abstain")
                           or action.get("allow_pre_resolution"))
            if (flagged and missing_fields is not None
                    and not _flagged_route_relevant(action, missing_fields)):
                continue
            payload = {
                "id": item.get("asset_id"),
                "type": "tool_route",
                "title": item.get("title"),
                "tool": action.get("tool"),
                "when_gap": action.get("when_gap"),
                "expected_support": list(action.get("expected_support") or []),
                "allow_pre_abstain": bool(action.get("allow_pre_abstain", False)),
                "args_template": action.get("args_template") or {},
            }
            # Keep legacy asset rendering byte-identical when the new flag is
            # absent; only assets that explicitly declare it change the prompt.
            if "allow_pre_resolution" in action:
                payload["allow_pre_resolution"] = bool(
                    action.get("allow_pre_resolution"))
        else:
            continue
        out.append(payload)
    return out


def _route_matches_gap(hint: dict[str, Any], gap_field: str) -> bool:
    if hint.get("asset_type") != "tool_route":
        return False
    action = hint.get("action") or {}
    when_gap = action.get("when_gap")
    gaps = when_gap if isinstance(when_gap, list) else [when_gap]
    return gap_field in gaps


def find_experience_tool_route(
    experience_hints: Iterable[dict[str, Any]], gap_field: str,
) -> dict[str, Any] | None:
    for hint in experience_hints or []:
        if _route_matches_gap(hint, gap_field):
            return hint
    return None


def _render_template_value(value: Any, context: dict[str, str]) -> Any:
    if isinstance(value, str):
        out = value
        for placeholder, replacement in context.items():
            out = out.replace(placeholder, replacement)
        return out
    return value


def compile_tool_route(ticket: dict[str, Any], gap: Any,
                       hint: dict[str, Any]) -> dict[str, Any]:
    """Compile one validated tool route into concrete read-only tool args."""
    action = hint.get("action") or {}
    tool = str(action.get("tool") or "")
    if tool not in ALLOWED_TOOLS:
        raise ValueError(f"unsupported route tool:{tool}")
    gap_field = str(getattr(gap, "field", None) or
                    (gap.get("field") if isinstance(gap, dict) else "") or "")
    if gap_field not in ALLOWED_GAP_FIELDS:
        raise ValueError(f"unsupported gap field:{gap_field}")
    raw_ticket = ticket if isinstance(ticket, dict) else {}
    call = str((raw_ticket.get("candidate") or {}).get("call") or "")
    call_parts = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", call)
    call_symbol = call_parts[-1] if call_parts else ""
    try:
        line_no = int(raw_ticket.get("line") or 1)
    except (TypeError, ValueError):
        line_no = 1
    context = {
        "{ticket.file}": str(raw_ticket.get("file") or ""),
        "{ticket.line}": str(max(1, line_no)),
        "{ticket.call}": call,
        "{ticket.call_symbol}": call_symbol,
        "{ticket.language}": str(raw_ticket.get("language") or ""),
        "{gap.field}": gap_field,
    }
    template = dict(action.get("args_template") or {})
    args: dict[str, Any] = {}
    for key, raw_value in template.items():
        if key in {"file", "from_file"}:
            if raw_value != "{ticket.file}" or not context["{ticket.file}"]:
                raise ValueError(f"invalid {key} placeholder")
            args[key] = context["{ticket.file}"]
        elif key == "line":
            if raw_value != "{ticket.line}":
                raise ValueError("line must use {ticket.line}")
            args[key] = max(1, line_no)
        else:
            rendered = _render_template_value(raw_value, context)
            if isinstance(rendered, str) and ("{" in rendered or "}" in rendered):
                raise ValueError(f"unresolved placeholder in arg:{key}")
            if key in {"pattern", "key_pattern", "symbol"} and not str(rendered).strip():
                raise ValueError(f"empty compiled arg:{key}")
            args[key] = rendered
    if tool == "inspect_code_window":
        args.setdefault("file", context["{ticket.file}"])
        args.setdefault("line", max(1, line_no))
        if not args.get("file"):
            raise ValueError("inspect_code_window requires ticket file")
    elif tool == "trace_symbol_def":
        args.setdefault("from_file", context["{ticket.file}"])
        args.setdefault("symbol", gap_field)
        if not str(args.get("symbol") or "").strip():
            raise ValueError("trace_symbol_def requires a symbol")
    elif tool == "grep_repo":
        args.setdefault("pattern", gap_field)
        if not str(args.get("pattern") or "").strip():
            raise ValueError("grep_repo requires a pattern")
    elif tool == "find_calls":
        args.setdefault("symbol", call or gap_field)
        if not str(args.get("symbol") or "").strip():
            raise ValueError("find_calls requires a symbol")
    elif tool == "lookup_config":
        args.setdefault("key_pattern", gap_field)
        if not str(args.get("key_pattern") or "").strip():
            raise ValueError("lookup_config requires a key pattern")
    return args


def apply_experience_tool_routes(gaps: list[Any],
                                 experience_hints: Iterable[dict[str, Any]],
                                 ticket: dict[str, Any], *,
                                 only_missing: bool = True) -> list[dict[str, Any]]:
    """Apply the highest-ranked matching tool route to each gap.

    The caller supplies gaps as ``EvidenceGap`` objects (or mutable dicts).
    Only validated routes from the retrieved set are considered.
    """
    hints = list(experience_hints or [])
    applied: list[dict[str, Any]] = []
    for gap in gaps:
        field = str(getattr(gap, "field", None) or
                    (gap.get("field") if isinstance(gap, dict) else "") or "")
        current_tool = (gap.get("tool") if isinstance(gap, dict)
                        else getattr(gap, "tool", None))
        if only_missing and current_tool in ALLOWED_TOOLS:
            continue
        for hint in hints:
            if not _route_matches_gap(hint, field):
                continue
            try:
                args = compile_tool_route(ticket, gap, hint)
                action = hint.get("action") or {}
                if not isinstance(action.get("args_template"), dict):
                    raise ValueError("args_template must be an object")
                # Validate concrete route data through the same schema as assets
                # so retrieved objects cannot smuggle an arbitrary tool call.
                check = make_asset(
                    asset_type="tool_route",
                    title=str(hint.get("title") or "route check"),
                    when={"language": str(ticket.get("language") or "unknown")},
                    action={
                        "tool": action.get("tool"),
                        "when_gap": action.get("when_gap"),
                        "expected_support": action.get("expected_support") or [],
                        "args_template": action.get("args_template") or {},
                    },
                    provenance={"source": "runtime-check"},
                )
                if validate_asset(check):
                    raise ValueError("route validation failed")
            except (ValueError, TypeError):
                continue
            if isinstance(gap, dict):
                gap["tool"] = str(action.get("tool"))
                gap["args"] = args
                gap["supports"] = list(action.get("expected_support") or [])
            else:
                gap.tool = str(action.get("tool"))
                gap.args = args
                gap.supports = list(action.get("expected_support") or [])
            applied.append({
                "asset_id": hint.get("asset_id"),
                "gap_field": field,
                "tool": action.get("tool"),
            })
            break
    return applied


def load_assets(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.is_file():
        return []
    out: list[dict[str, Any]] = []
    for lineno, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{target}:{lineno}: invalid JSON: {exc}") from exc
        errors = validate_asset(row)
        if errors:
            raise ValueError(f"{target}:{lineno}: {'; '.join(errors)}")
        out.append(row)
    return out


def write_assets(path: str | Path, assets: Iterable[dict[str, Any]]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for asset in assets:
        row = rehash_asset(asset)
        errors = validate_asset(row)
        if errors:
            raise ValueError(f"{row.get('asset_id')}: {'; '.join(errors)}")
        lines.append(json.dumps(row, ensure_ascii=False, sort_keys=True))
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    tmp.replace(target)


def append_trial(path: str | Path, *, asset_id: str, round_number: int,
                 split: str, triggered_tickets: int, seen_repos: int,
                 observed: dict[str, Any], status: str) -> dict[str, Any]:
    if status not in {"kept", "revised", "rejected"}:
        raise ValueError("trial status must be kept, revised, or rejected")
    entry = {
        "asset_id": str(asset_id),
        "round": int(round_number),
        "split": str(split),
        "triggered_tickets": int(triggered_tickets),
        "seen_repos": int(seen_repos),
        "observed": dict(observed or {}),
        "status": status,
    }
    errors = _safe_strings(entry, "trial")
    if errors:
        raise ValueError("; ".join(errors))
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return entry
