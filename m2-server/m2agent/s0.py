"""S0 minimal evidence-induction loop (W4 D5).

The loop:
  E0 = local preview + structural repo map + config index
  synthesis -> fact + field_evidence + gaps
  normalize/validate fact; required fields need evidence
  gaps -> targeted tool tasks -> EvidenceUnit (deterministic constructor)
  re-synthesize from the full evidence set
  accept only if the fact is schema-valid and every non-null field is grounded.

This is deliberately a prototype; the 7B constructor hook is optional.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .experience import (
    apply_experience_tool_routes,
    find_experience_tool_route,
    render_experience_hints,
    ticket_missing_fields,
    tool_route_has_trigger_key,
    tool_route_trigger_matches,
)
from .hypotheses import HypothesisPlan, pareto_front, score_hypothesis
from .knowledge import KnowledgeBase, KnowledgeEvidence, build_ticket_query
from .tools import BudgetExceeded, ToolError, Toolbox
from .usage_evidence import (
    DEFAULT_RECALL_THRESHOLD,
    UsageEvidenceDecision,
    build_usage_followups,
    resolve_usage_evidence,
)
from .usage_policy import (
    UsageCandidate, UsageResolution, USAGE_VALUES, USAGE_LOOKUP,
    knowledge_usage_candidates, normalize_usage, resolve_usage,
)

MAX_ROUNDS = 3
MAX_GAP_TASKS_PER_ROUND = 2

ALLOWED_TOOLS = {
    "inspect_code_window",
    "grep_repo",
    "trace_symbol_def",
    "find_calls",
    "lookup_config",
    "lookup_knowledge",
}
FORCED_DIAGNOSTIC_TOOLS = {"trace_symbol_def", "inspect_code_window"}

CRYPTO_FIELDS = ("primitive", "mode", "curve", "key_size")
# Backward-compatible alias for the pre-v7 validator/tests.
FACT_FIELDS = ("primitive", "mode", "curve", "key_size", "usage")

PRIMITIVE_VALUES = {
    "RSA", "ECDSA", "ECDH", "DH", "DSA", "Ed25519", "Ed448", "X25519",
    "AES", "ChaCha20", "3DES", "DES", "RC4", "MD5", "SHA-1", "SHA-256",
    "SHA-384", "SHA-512", "SHA-3", "HMAC", "ML-KEM", "ML-DSA", "SLH-DSA",
    "UNKNOWN",
}
EXPANSION_PRIMITIVES = {
    "PBKDF2", "HKDF", "scrypt", "bcrypt", "Argon2", "Hybrid",
}
EXPANSION_PRIMITIVE_ALIASES = {
    "ARGON2": "Argon2",
    "ARGON2I": "Argon2",
    "ARGON2D": "Argon2",
    "ARGON2ID": "Argon2",
    "BCRYPT": "bcrypt",
    "SCRYPT": "scrypt",
    "HKDF": "HKDF",
    "PBKDF2": "PBKDF2",
    "HYBRID": "Hybrid",
    "XWING": "Hybrid",
    "X-WING": "Hybrid",
}
SUPPORTED_SCHEMA_PROFILES = {"legacy", "expansion-v1"}
EXPANSION_MODE_REQUIRED = {"PBKDF2", "HKDF", "scrypt", "bcrypt", "Argon2", "Hybrid"}
EXPANSION_KDF_PRIMITIVES = {"PBKDF2", "HKDF", "scrypt"}
EXPANSION_NO_KEY_SIZE_PRIMITIVES = {"bcrypt", "Argon2", "Hybrid"}
PRIMITIVE_ALIASES = {
    "HS256": "HMAC", "HS384": "HMAC", "HS512": "HMAC",
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "ECDSA", "ES384": "ECDSA", "ES512": "ECDSA",
    "EDDSA": "Ed25519",
}
SIZE_REQUIRED = {"RSA", "AES", "3DES", "DES", "RC4"}
CONTEXTUAL_SIZE_REQUIRED = {"DSA", "DH"}
CURVE_REQUIRED = {"ECDSA", "ECDH", "Ed25519", "Ed448", "X25519"}
SELF_NAMED_CURVES = {"Ed25519": "Ed25519", "Ed448": "Ed448", "X25519": "X25519"}
CURVE_VALUES = {
    "P-256", "P-384", "P-521", "SECP256R1", "SECP384R1",
    "SECP521R1", "SECP256K1", "X25519", "Ed25519", "Ed448",
}
PQC_PRIMITIVES = {"ML-KEM", "ML-DSA", "SLH-DSA"}

SYSTEM_PROMPT = """You are the synthesis engine of a cryptography audit.
You receive a ticket, a structural repository map, and an evidence set.
Synthesize the cryptographic fact from the evidence, or identify exactly what
evidence is missing. Usage is NOT part of the fact; propose usage candidates.

Allowed primitive values:
RSA, ECDSA, ECDH, DH, DSA, Ed25519, Ed448, X25519, AES, ChaCha20, 3DES, DES,
RC4, MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA-3, HMAC, ML-KEM, ML-DSA,
SLH-DSA, UNKNOWN.
Aliases: HS256/HS384/HS512 -> HMAC; RS256/PS256 -> RSA; ES256 -> ECDSA;
EdDSA -> Ed25519.

Allowed usage values:
Authentication_Signature, Key_Exchange, Data_At_Rest_Encryption,
Data_In_Transit_Encryption, Password_Hashing, Token_Signing,
Non_Security_Checksum, Cache_Key, Test_Vector, Capability_Probe,
Documentation, Unknown.

Crypto field rules:
- HMAC: curve is NOT applicable (null); mode is optional and only "HMAC-<HASH>"
  when the hash is visible; key_size is optional.
- ECDSA/ECDH: curve is required; key_size MUST be null; mode MUST be null.
- Ed25519/Ed448/X25519: the primitive fixes the curve; set curve to the
  primitive name and cite the same source evidence as primitive; key_size MUST
  be null.
- RSA/AES/3DES/DES/RC4: key_size is required; curve MUST be null.
- DSA/DH: key_size is required only at key generation or parameter
  initialization sites; KeyFactory, Signature, and KeyAgreement sites use
  key_size=null. curve MUST be null; mode is optional.
- AES: key_size is required; mode is GCM/CBC/CTR/... when visible.
- ML-KEM/ML-DSA/SLH-DSA: mode (parameter set) is required.
- Never write "UNKNOWN", "N/A", "digest", "generate", or a code expression into
  mode/curve; use null instead.
- key_size is an integer or null; 0 is not a valid size.
- Do not create gaps for fields that are not applicable to the primitive.
- A non-null fact field MUST cite evidence ids in `field_evidence`.

Usage rules:
- Do NOT put usage inside `fact`.
- Return up to 3 `usage_candidates`, each with a usage value, evidence ids
  and/or a short cue. Candidates are proposals; the harness resolves them.
- JWT/JWS/session token issuance -> Token_Signing;
  TLS/SSH handshake/record MAC or transcript hash -> Data_In_Transit_Encryption;
  auxiliary HMAC inside a signature implementation (e.g. RFC6979) -> Authentication_Signature;
  test code / test vectors -> Test_Vector;
  a keygen helper with no unique purpose -> Unknown.
- If difficulty is L4_Hard_Negative or l4_subtype is TEST_CODE, return exactly
  one candidate: Test_Vector.
- If no usage can be proposed, return an empty list, not a made-up value.

Other rules:
- If a required crypto field is missing and no evidence can be obtained, emit a gap;
  if the gap cannot be closed, return an Abstain.
- Re-synthesize from the full evidence set; do not extend a previous answer.
- Return ONE JSON object, no markdown.

Output:
{
  "fact": {"primitive": "AES", "mode": "GCM", "curve": null, "key_size": 256},
  "usage_candidates": [
    {"usage": "Data_At_Rest_Encryption", "evidence_ids": ["ev_1"],
     "confidence": 0.7, "cue": "encrypt_to_keystore"}
  ],
  "field_evidence": {"primitive": ["ev_0"], "mode": ["ev_0"], "key_size": ["ev_0"]},
  "gaps": [
    {"field": "key_size", "gap_type": "missing_value", "why": "...",
     "tool": "lookup_config", "args": {"key_pattern": "key_size|bits"}}
  ],
  "confidence": 0.0
}

If the evidence is sufficient and every non-null crypto field is grounded,
return gaps=[].
If a required crypto field is missing but a tool could add evidence, return
fact + gaps. Do NOT return Abstain just because the initial window is incomplete.
Only return Abstain when no tool task could possibly add evidence:
{"resolution": "Abstain", "abstain_reason": "..."}

Gap task examples:
- key_size missing: {"field":"key_size","gap_type":"missing_value","tool":"lookup_config","args":{"key_pattern":"key_size|keySize|bits"}}
- curve missing: {"field":"curve","gap_type":"missing_value","tool":"trace_symbol_def","args":{"symbol":"curve"}}
- primitive missing: {"field":"primitive","gap_type":"missing_value","tool":"grep_repo","args":{"pattern":"AES|RSA|ECDSA|HMAC|ML-KEM|ML-DSA"}}
Use only the allowed tools; do not invent tool names.
"""

S0_AGENT_VERSION = "w5.s0.v4"
S0_EXPERIENCE_HINT_DELIVERY = "system_checklist"
S0_AGENT_VERSION_EXPANSION = "w5.s0.v4+expansion-v1"


def _build_expansion_prompt(base: str) -> str:
    prompt = base.replace(
        "SLH-DSA, UNKNOWN.\nAliases:",
        "SLH-DSA, PBKDF2, HKDF, scrypt, bcrypt, Argon2, Hybrid, UNKNOWN.\n"
        "Aliases: ARGON2ID/ARGON2I/ARGON2D -> Argon2; X-Wing -> Hybrid.",
        1,
    )
    marker = "- ML-KEM/ML-DSA/SLH-DSA: mode (parameter set) is required.\n"
    addition = (
        marker
        + "- PBKDF2/HKDF/scrypt: mode is required to resolve "
          "(for example PBKDF2-HMAC-SHA256, HKDF-SHA512, scrypt); "
          "key_size is the derived key bits only when visible and used as a key.\n"
        + "- bcrypt/Argon2: mode is required to resolve (bcrypt, Argon2id/i/d); "
          "key_size MUST be null.\n"
        + "- Hybrid: mode is required and must be the exact source/API combination name; "
          "key_size MUST be null.\n"
        + "- These expansion primitives still require source evidence; do not invent "
          "a mode, parameter set, or key size from a class name alone.\n"
    )
    if marker not in prompt:
        raise RuntimeError("S0 expansion prompt marker not found")
    prompt = prompt.replace(marker, addition, 1)
    test_marker = (
        "- If difficulty is L4_Hard_Negative or l4_subtype is TEST_CODE, return exactly\n"
        "  one candidate: Test_Vector."
    )
    test_override = (
        test_marker
        + "\n- In expansion-v1, l4_subtype CAPABILITY_PROBE overrides the L4 rule: "
          "do not return Test_Vector; propose Capability_Probe only when the "
          "source shows an algorithm/provider capability check."
    )
    if test_marker not in prompt:
        raise RuntimeError("S0 expansion capability-probe marker not found")
    return prompt.replace(test_marker, test_override, 1)


SYSTEM_PROMPT_EXPANSION = _build_expansion_prompt(SYSTEM_PROMPT)


def system_prompt_for_profile(schema_profile: str = "legacy") -> str:
    if schema_profile not in SUPPORTED_SCHEMA_PROFILES:
        raise ValueError(f"unsupported schema_profile: {schema_profile!r}")
    return SYSTEM_PROMPT_EXPANSION if schema_profile == "expansion-v1" else SYSTEM_PROMPT
EXPERIENCE_HINT_RULES = """Retrieved experience hints are evidence-handling checklists.
They are NOT labels and NOT source evidence. When a hint applies and its
precondition is visibly satisfied by source evidence:
- carry out the requested evidence inspection or calculation before resolving;
- populate the resulting evidence-grounded field, including fields the base
  rules call optional, and cite only real source evidence ids;
- preserve other fields already supported by source evidence;
- if the precondition is not satisfied, do not infer a value.
- a tool_route is conditional: use it only when you emit a gap for its
  when_gap field, or when its explicit pre-abstain/pre-resolution permission
  applies; never clear or alter another field that is already supported.
Never use a hint id as field evidence and never copy a value from a hint.
"""

KNOWLEDGE_RULES = """
Knowledge evidence rules (only active when the knowledge layer is enabled):
- Source evidence and knowledge hints are separate sections. Hints are public
  API/standard semantics, NOT source-code evidence.
- Knowledge hints may support usage_candidates and semantic API/protocol
  mappings, but never cite knowledge ids (ev_kb_*) in field_evidence for
  primitive/mode/curve/key_size; those fields MUST cite source evidence ids.
- Never copy a default size or example size from knowledge as the code's actual
  key_size.
- You may request the lookup_knowledge tool with args:
  {"query": "...", "kind": "any|api|protocol|standard|parameter",
   "context": {"calls": [...], "imports": [...], "context": "..."}, "top_k": 3}
  when an API/protocol semantic mapping is needed.
"""


S0_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "fact": {
            "type": "object",
            "properties": {
                "primitive": {"type": ["string", "null"]},
                "mode": {"type": ["string", "null"]},
                "curve": {"type": ["string", "null"]},
                "key_size": {"type": ["integer", "null"]},
            },
            "additionalProperties": False,
        },
        "usage_candidates": {
            "type": "array",
            "maxItems": 3,
            "items": {
                "type": "object",
                "properties": {
                    "usage": {"type": "string", "enum": sorted(USAGE_VALUES)},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"type": "number"},
                    "cue": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        "field_evidence": {
            "type": "object",
            "additionalProperties": {"type": "array", "items": {"type": "string"}},
        },
        "gaps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "field": {"type": "string"},
                    "gap_type": {"type": "string"},
                    "why": {"type": "string"},
                    "tool": {"type": ["string", "null"]},
                    "args": {"type": "object"},
                },
                "additionalProperties": False,
            },
        },
        "confidence": {"type": "number"},
        "resolution": {"type": "string", "enum": ["Abstain", "Failed_Evidence"]},
        "abstain_reason": {"type": "string"},
    },
    "additionalProperties": False,
}


@dataclass
class EvidenceUnit:
    evidence_id: str
    kind: str
    summary: str
    file_path: str
    start_line: int
    end_line: int
    raw_code: str
    source_tool: str
    supports: list[str] = field(default_factory=list)
    confidence: float = 0.5
    focus_line: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "summary": self.summary,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "raw_code": self.raw_code,
            "source_tool": self.source_tool,
            "supports": list(self.supports),
            "confidence": self.confidence,
        }
        if self.focus_line is not None:
            payload["focus_line"] = self.focus_line
        return payload

    def to_prompt_dict(self) -> dict[str, Any]:
        payload = {
            "id": self.evidence_id,
            "kind": self.kind,
            "location": f"{self.file_path}:{self.start_line}-{self.end_line}",
            "supports": list(self.supports),
            "summary": self.summary,
        }
        if self.kind in {"local", "call"}:
            payload["raw_code"] = self.raw_code[:4000]
        return payload


@dataclass
class EvidenceGap:
    field: str
    gap_type: str
    why: str = ""
    tool: Optional[str] = None
    args: dict[str, Any] = field(default_factory=dict)
    supports: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceGap":
        return cls(
            field=str(data.get("field") or ""),
            gap_type=str(data.get("gap_type") or "field_not_visible"),
            why=str(data.get("why") or ""),
            tool=data.get("tool"),
            args=dict(data.get("args") or {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return {"field": self.field, "gap_type": self.gap_type, "why": self.why,
                "tool": self.tool, "args": self.args}


@dataclass
class S0Result:
    status: str  # accepted | abstain
    fact: dict[str, Any]
    field_evidence: dict[str, list[str]]
    evidence: list[Any]
    gaps: list[EvidenceGap]
    rounds: int
    tool_calls: int
    reason: Optional[str] = None
    crypto_fact: dict[str, Any] = field(default_factory=dict)
    usage_candidates: list[UsageCandidate] = field(default_factory=list)
    usage_resolution: Optional[UsageResolution] = None
    knowledge_hints: list[Any] = field(default_factory=list)
    knowledge_audit: dict[str, Any] = field(default_factory=dict)
    hypothesis_audit: dict[str, Any] = field(default_factory=dict)
    usage_audit: dict[str, Any] = field(default_factory=dict)
    experience_audit: dict[str, Any] = field(default_factory=dict)
    diagnostic_audit: dict[str, Any] = field(default_factory=dict)

    def resolution_status(self) -> str:
        if self.status != "accepted":
            return "abstain"
        if self.usage_resolution is not None and self.usage_resolution.manual_review:
            return "manual_review"
        return "resolved"

    def to_dict(self) -> dict[str, Any]:
        crypto = self.crypto_fact or {k: self.fact.get(k) for k in CRYPTO_FIELDS}
        payload = {
            "status": self.status,
            "resolution_status": self.resolution_status(),
            "fact": self.fact,
            "crypto_fact": crypto,
            "usage_candidates": [c.to_dict() for c in self.usage_candidates],
            "usage_resolution": self.usage_resolution.to_dict() if self.usage_resolution else None,
            "field_evidence": self.field_evidence,
            "evidence": [e.to_dict() for e in self.evidence],
            "knowledge_hints": [e.to_dict() for e in self.knowledge_hints],
            "knowledge_audit": dict(self.knowledge_audit),
            "hypothesis_audit": dict(self.hypothesis_audit),
            "gaps": [g.to_dict() for g in self.gaps],
            "rounds": self.rounds,
            "tool_calls": self.tool_calls,
            "reason": self.reason,
        }
        if self.usage_audit:
            payload["usage_audit"] = dict(self.usage_audit)
        if self.experience_audit:
            payload["experience_audit"] = dict(self.experience_audit)
        if self.diagnostic_audit:
            payload["diagnostic_audit"] = dict(self.diagnostic_audit)
        return payload


# ---------------------------------------------------------------------------
# Minimal repository map
# ---------------------------------------------------------------------------

_SKIP_DIRS = {".git", ".github", ".gitlab", ".idea", "__pycache__", ".venv", "venv",
              "node_modules", "target", "build", "dist"}
_CONFIG_SUFFIXES = {".yaml", ".yml", ".json", ".properties", ".toml", ".env", ".xml"}
_SOURCE_SUFFIXES = {".py", ".java"}
_JAVA_METHOD_RE = re.compile(
    r"^\s*(?:(?:public|protected|private|static|final|abstract|synchronized|"
    r"native|default|strictfp)\s+)*"
    r"(?!if\b|for\b|while\b|switch\b|catch\b|return\b|new\b)"
    r"(?:<[^>]+>\s*)?[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\("
)
_PY_METHOD_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
_AUTH_METHOD_RE = re.compile(
    r"(?:sign|verify|auth|attest|credential|assertion|proofknow|proofequal|pinauth|fingerprint)",
    re.I,
)


class RepoMap:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()

    def _files(self, suffixes: set[str]) -> list[Path]:
        out = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.suffix not in suffixes:
                continue
            if any(part in _SKIP_DIRS for part in path.relative_to(self.root).parts):
                continue
            out.append(path)
        return out

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def imports_for(self, file: str) -> list[str]:
        path = self.root / file
        if not path.is_file():
            return []
        out = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            text = line.strip()
            if text.startswith(("import ", "from ", "import static ")):
                out.append(text)
            if len(out) >= 30:
                break
        return out

    def classes_for(self, file: str) -> list[str]:
        path = self.root / file
        if not path.is_file():
            return []
        pattern = re.compile(
            r"^\s*(?:(?:public|private|protected|static|final|abstract|sealed|non-sealed)\s+)*"
            r"(class|interface|enum|record)\s+([A-Za-z_]\w*)"
        )
        out = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = pattern.search(line)
            if match:
                out.append(match.group(2))
        return out[:20]

    def enclosing_scope(self, file: str, line: int) -> str:
        path = self.root / file
        if not path.is_file():
            return ""
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        patterns = [
            re.compile(r"^\s*(?:def|class)\s+([A-Za-z_]\w*)"),
            re.compile(r"^\s*(?:public|private|protected|static|final|synchronized|native|abstract|"
                       r"transient|volatile|\s)+[\w<>\[\], .]+\s+([A-Za-z_]\w*)\s*\("),
        ]
        for i in range(min(line, len(lines)) - 1, max(-1, line - 80), -1):
            for pattern in patterns:
                match = pattern.search(lines[i])
                if match:
                    return match.group(1)
        return ""

    def _method_at(self, lines: list[str], index: int) -> str:
        """Return the nearest Java/Python method declaration above a line."""
        for i in range(min(index, len(lines) - 1), max(-1, index - 240), -1):
            match = _JAVA_METHOD_RE.match(lines[i]) or _PY_METHOD_RE.match(lines[i])
            if match:
                return match.group(1)
        return ""

    def protocol_usage_context(self, file: str, line: int) -> dict[str, Any]:
        """Extract deterministic protocol/API context for usage attribution.

        This is intentionally only a context summary (method names and explicit
        protocol identifiers); it never decides a usage by itself.
        """
        path = self.root / file
        if not path.is_file():
            return {}
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        current = lines[line - 1] if 1 <= line <= len(lines) else ""
        whole = "\n".join(lines).lower()

        variable = ""
        for pattern in (
            r"\b([A-Za-z_]\w*)\s*=\s*MessageDigest\s*\.\s*getInstance\b",
            r"\bMessageDigest\s+([A-Za-z_]\w*)\s*=",
        ):
            match = re.search(pattern, current, re.I)
            if match:
                variable = match.group(1)
                break

        hash_usage_methods: list[str] = []
        hash_auth_methods: list[str] = []
        if variable:
            declarations = [
                i for i, text in enumerate(lines)
                if re.search(rf"\bMessageDigest\s+{re.escape(variable)}\b", text, re.I)
            ]
            local_declaration = bool(re.search(
                rf"\bMessageDigest\s+{re.escape(variable)}\b", current, re.I))
            field_scope = any(i < line - 1 for i in declarations) and not local_declaration
            current_method = "" if field_scope else self._method_at(lines, line - 1)
            usage_re = re.compile(
                rf"\b{re.escape(variable)}\s*\.\s*(?:update|doFinal|digest|reset)\b",
                re.I,
            )
            for i, text in enumerate(lines):
                if not usage_re.search(text):
                    continue
                method = self._method_at(lines, i)
                if not method:
                    continue
                if not field_scope and current_method and method != current_method:
                    continue
                if method not in hash_usage_methods:
                    hash_usage_methods.append(method)
                if _AUTH_METHOD_RE.search(method) and method not in hash_auth_methods:
                    hash_auth_methods.append(method)

        protocols: list[str] = []
        for name, pattern in (
            ("fido2", r"\b(?:fido2|ctap2?|webauthn|authenticator)\b"),
            ("javacard", r"\b(?:javacard|smartcard|applet)\b"),
            ("otr", r"(?:otr4j|otrcrypto|off[- ]the[- ]record|authcontext)"),
            ("jwe", r"\b(?:jwe|compact_serialization|protected_header)\b"),
        ):
            if re.search(pattern, whole, re.I):
                protocols.append(name)

        return {
            "target_line": current.strip()[:240].lower(),
            "target_method": self.enclosing_scope(file, line).lower(),
            "hash_variable": variable,
            "hash_usage_methods": hash_usage_methods,
            "hash_auth_methods": hash_auth_methods,
            "protocols": protocols,
            "crypto_context": bool(re.search(
                r"\b(?:ecpoint|ecprivatekey|ecpublickey|signature|keyagreement|"
                r"keypair|ecdsa|ecdh|bignat|publickey|privatekey)\b",
                whole,
                re.I,
            )),
            "key_agreement_api": bool(re.search(
                r"\bkeyagreement\s*\.\s*getinstance\b", whole, re.I)),
            "signature_api": bool(re.search(
                r"\b(?:signature\s*\.\s*getinstance|attester\s*\.\s*sign|"
                r"getecsig|signedjwt|jwtbuilder)\b", whole, re.I)),
            "credential_context": bool(re.search(
                r"(?:credential|credkey|attester|signingkey)", whole, re.I)),
        }

    def callers(self, symbol: str, limit: int = 5) -> list[str]:
        if not symbol:
            return []
        call = re.compile(rf"\b{re.escape(symbol.split('.')[-1])}\s*\(")
        out = []
        for path in self._files(_SOURCE_SUFFIXES):
            for i, text in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if call.search(text):
                    out.append(f"{self._rel(path)}:{i}: {text.strip()[:160]}")
                    if len(out) >= limit:
                        return out
        return out

    def config_keys(self, limit: int = 20) -> list[str]:
        out = []
        for path in self._files(_CONFIG_SUFFIXES):
            for i, text in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if re.match(r"^\s*[\w.-]+\s*[:=]", text):
                    out.append(f"{self._rel(path)}:{i}: {text.strip()[:160]}")
                    if len(out) >= limit:
                        return out
        return out

    def summary(self) -> dict[str, Any]:
        return {"root": str(self.root),
                "source_files": len(self._files(_SOURCE_SUFFIXES)),
                "config_files": len(self._files(_CONFIG_SUFFIXES))}


# ---------------------------------------------------------------------------
# Fact normalization / validation
# ---------------------------------------------------------------------------


def _clean_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def normalize_primitive(value: Any, *, schema_profile: str = "legacy") -> Optional[str]:
    if schema_profile not in SUPPORTED_SCHEMA_PROFILES:
        raise ValueError(f"unsupported schema_profile: {schema_profile!r}")
    text = _clean_text(value)
    if text is None:
        return None
    upper = text.upper()
    if upper in PRIMITIVE_ALIASES:
        return PRIMITIVE_ALIASES[upper]
    if schema_profile == "expansion-v1":
        if upper in EXPANSION_PRIMITIVE_ALIASES:
            return EXPANSION_PRIMITIVE_ALIASES[upper]
        if upper.startswith("PBKDF2"):
            return "PBKDF2"
        if upper.startswith("HKDF"):
            return "HKDF"
        compact = re.sub(r"[^A-Z0-9]", "", upper)
        if ("MLDSA" in compact and "ED25519" in compact) or (
                "MLKEM" in compact and ("ED25519" in compact or "RSA" in compact)):
            return "Hybrid"
        if compact.startswith("MLKEM"):
            return "ML-KEM"
        if compact.startswith("MLDSA"):
            return "ML-DSA"
        if compact.startswith("SLHDSA"):
            return "SLH-DSA"
    candidates = PRIMITIVE_VALUES
    if schema_profile == "expansion-v1":
        candidates = PRIMITIVE_VALUES | EXPANSION_PRIMITIVES
    for candidate in candidates:
        if candidate.upper() == upper:
            return candidate
    return None


def _clean_mode(value: Any, primitive: Optional[str], *,
                schema_profile: str = "legacy") -> Optional[str]:
    text = _clean_text(value)
    if text is None:
        return None
    low = text.lower()
    if low in {"unknown", "n/a", "na", "none", "null", "digest", "generate",
               "symmetric", "encoding", "-"}:
        return None
    if "(" in text or ")" in text or "." in text:
        return None
    if schema_profile == "expansion-v1" and primitive in EXPANSION_PRIMITIVES:
        compact = re.sub(r"[^a-z0-9]", "", low)
        if primitive == "Argon2":
            return {
                "argon2id": "Argon2id",
                "argon2i": "Argon2i",
                "argon2d": "Argon2d",
            }.get(compact)
        if primitive == "bcrypt":
            return {
                "bcrypt": "bcrypt",
                "bcrypt2": "bcrypt",
                "bcrypt2a": "bcrypt",
                "bcrypt2b": "bcrypt",
                "bcrypt2y": "bcrypt",
                "bcryptpbkdf": "bcrypt_pbkdf",
            }.get(compact)
        if primitive == "scrypt":
            return "scrypt" if compact == "scrypt" else None
        if primitive == "PBKDF2":
            match = re.fullmatch(
                r"pbkdf2(?:with)?(?:hmac)?(sha1|sha224|sha256|sha384|sha512)",
                compact)
            if match:
                return f"PBKDF2-HMAC-{match.group(1).upper()}"
            return None
        if primitive == "HKDF":
            match = re.fullmatch(
                r"hkdf(?:with)?(?:hmac)?(sha1|sha224|sha256|sha384|sha512)",
                compact)
            if match:
                return f"HKDF-{match.group(1).upper()}"
            return None
        if primitive == "Hybrid":
            if compact == "hybrid" or not re.search(
                    r"(?:mlkem|mldsa|slhdsa|rsa|ecdsa|ed25519|ed448|x25519)",
                    compact):
                return None
            return text
    if schema_profile == "expansion-v1" and primitive == "AES":
        compact = re.sub(r"[^a-z0-9]", "", low)
        if compact in {"aesgcmsiv", "aessiv", "gcmsiv", "siv"}:
            return "SIV"
    if primitive and low == primitive.lower():
        return None
    if primitive in CURVE_REQUIRED:
        return None
    if primitive == "HMAC":
        if low.startswith("hmac-"):
            suffix = text[5:].replace("-", "").upper()
            return f"HMAC-{suffix}"
        if low in {"hs256", "hs384", "hs512"}:
            return f"HMAC-SHA{low[2:].upper()}"
        if low in {"sha1", "sha256", "sha384", "sha512", "md5", "sha-1", "sha-256",
                   "sha-384", "sha-512"}:
            return f"HMAC-{text.upper().replace('-', '')}"
        return None
    if primitive == "AES" and low == "aes":
        return None
    if primitive in PQC_PRIMITIVES:
        compact = re.sub(r"[^A-Za-z0-9]", "", text).upper()
        if primitive == "SLH-DSA":
            match = re.fullmatch(
                r"SLHDSA(SHA2|SHAKE)(128|192|256)(S|F)", compact)
            if match:
                return f"SLH-DSA-{match.group(1)}-{match.group(2)}{match.group(3).lower()}"
            return None
        for prefix, canonical in (("MLKEM", "ML-KEM"), ("MLDSA", "ML-DSA"),
                                  ("SLHDSA", "SLH-DSA")):
            if compact.startswith(prefix):
                suffix = compact[len(prefix):]
                return f"{canonical}-{suffix}" if suffix else None
        if compact.isdigit():
            return f"{primitive}-{compact}"
        return None
    return text


def _clean_curve(value: Any, primitive: Optional[str]) -> Optional[str]:
    text = _clean_text(value)
    if text is None:
        return None
    low = text.lower()
    if low in {"unknown", "n/a", "na", "none", "null", "digest", "generate",
               "symmetric", "encoding", "-"}:
        return None
    if "(" in text or ")" in text or "." in text:
        return None
    if primitive not in CURVE_REQUIRED:
        return None
    upper = text.upper()
    mapping = {
        "P256": "P-256", "P-256": "P-256", "SECP256R1": "P-256",
        "NISTP256": "P-256", "NIST_P256": "P-256",
        "P384": "P-384", "P-384": "P-384", "SECP384R1": "P-384",
        "NISTP384": "P-384", "NIST_P384": "P-384",
        "P521": "P-521", "P-521": "P-521", "SECP521R1": "P-521",
        "NISTP521": "P-521", "NIST_P521": "P-521",
        "SECP256K1": "secp256k1", "SECP256K1": "secp256k1",
        "X25519": "X25519",
        "ED25519": "Ed25519", "ED448": "Ed448",
    }
    return mapping.get(upper, text)


def _plausible_key_size(primitive: Optional[str], value: int,
                        ticket: Any = None, *,
                        schema_profile: str = "legacy") -> bool:
    """Reject semantically impossible key sizes (e.g. DH 320)."""
    if schema_profile == "expansion-v1":
        if primitive in EXPANSION_KDF_PRIMITIVES:
            return value >= 8 and value % 8 == 0
        if primitive in EXPANSION_NO_KEY_SIZE_PRIMITIVES:
            return False
    if primitive == "RSA":
        # Production RSA stays at >=256 bits.  L4 test vectors may use
        # intentionally tiny keys (e.g. rsa.newkeys(64)) to exercise integer
        # arithmetic; allow those only for L4/test tickets.
        min_bits = 64 if ticket is not None and _is_l4(ticket) else 256
        return value >= min_bits and value % 8 == 0
    if primitive in {"DSA", "DH"}:
        return value >= 512 and value % 8 == 0
    if primitive == "AES":
        return value in {128, 192, 256}
    if primitive == "3DES":
        return value in {112, 168}
    if primitive == "DES":
        return value == 56
    if primitive == "ChaCha20":
        return value == 256
    if primitive == "HMAC":
        return value > 0
    return False


def _clean_key_size(value: Any, primitive: Optional[str], *,
                    schema_profile: str = "legacy") -> Optional[int]:
    if value is None or value == "":
        return None
    if primitive in CURVE_REQUIRED or primitive in PQC_PRIMITIVES:
        return None
    if schema_profile == "expansion-v1" and primitive in EXPANSION_NO_KEY_SIZE_PRIMITIVES:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _field_applicable(field_name: str, primitive: Optional[str], *,
                      schema_profile: str = "legacy") -> bool:
    if field_name == "curve":
        return primitive in CURVE_REQUIRED
    if field_name == "key_size":
        return (primitive in SIZE_REQUIRED or primitive in CONTEXTUAL_SIZE_REQUIRED
                or primitive == "HMAC"
                or (schema_profile == "expansion-v1"
                    and primitive in EXPANSION_KDF_PRIMITIVES))
    if field_name == "mode":
        return primitive in {"AES", "RSA", "HMAC", "ChaCha20", "DSA", "DH",
                             "ML-KEM", "ML-DSA", "SLH-DSA"} or (
            schema_profile == "expansion-v1" and primitive in EXPANSION_PRIMITIVES
        )
    return True


def _is_key_generation_context(ticket: Any) -> bool:
    """Whether a DSA/DH ticket points to key generation or parameter setup."""
    rule = str(_get(ticket, "source_rule_id") or "").lower()
    candidate = _get(ticket, "candidate", {}) or {}
    if not isinstance(candidate, dict):
        candidate = candidate.model_dump()
    call = str(candidate.get("call") or "").lower()
    if any(token in rule for token in ("keypairgen", "keygen", "key_generation")):
        return True
    return any(token in call for token in (
        "keypairgenerator", "keygenerator", "generatekeypair", "genkeypair",
    ))


def _key_size_required(primitive: Optional[str], ticket: Any = None, *,
                       schema_profile: str = "legacy") -> bool:
    if primitive in SIZE_REQUIRED:
        return True
    if primitive in CONTEXTUAL_SIZE_REQUIRED:
        return _is_key_generation_context(ticket) if ticket is not None else False
    return False


def _field_required(field_name: str, primitive: Optional[str], ticket: Any = None, *,
                    schema_profile: str = "legacy") -> bool:
    if field_name in {"primitive", "usage"}:
        return True
    if field_name == "key_size":
        return _key_size_required(
            primitive, ticket, schema_profile=schema_profile)
    if field_name == "curve":
        return primitive in CURVE_REQUIRED
    if field_name == "mode":
        return primitive in {"ML-KEM", "ML-DSA", "SLH-DSA"} or (
            schema_profile == "expansion-v1" and primitive in EXPANSION_MODE_REQUIRED
        )
    return False


def _is_l4(ticket: Any) -> bool:
    difficulty = str(_get(ticket, "difficulty") or "")
    subtype = str(_get(ticket, "l4_subtype") or "")
    return difficulty.endswith("L4_Hard_Negative") or subtype.endswith("TEST_CODE")


def _is_capability_probe(ticket: Any) -> bool:
    subtype = str(_get(ticket, "l4_subtype") or "").strip().upper()
    subtype = re.sub(r"[\s-]+", "_", subtype)
    return subtype == "CAPABILITY_PROBE"


def _test_vector_rule(ticket: Any, schema_profile: str = "legacy") -> bool:
    """Whether S0 must apply the hard L4/test Test_Vector rule."""
    if not _is_l4(ticket):
        return False
    # The expansion annotation contract separates capability probes from
    # ordinary L4 test vectors even when the locator difficulty is L4.
    return not (schema_profile == "expansion-v1" and _is_capability_probe(ticket))


def seed_fact(ticket: Any, *, schema_profile: str = "legacy") -> dict[str, Any]:
    """Seed the fact from the locator candidate/literal params (no labels)."""
    candidate = _get(ticket, "candidate", {}) or {}
    if not isinstance(candidate, dict):
        candidate = candidate.model_dump()
    raw: dict[str, Any] = {"primitive": candidate.get("primitive")}
    literals = candidate.get("literal_params") or {}
    if isinstance(literals, dict):
        algorithm = literals.get("algorithm")
        if schema_profile == "expansion-v1":
            raw["primitive"] = normalize_primitive(
                raw.get("primitive"), schema_profile=schema_profile)
            algorithm_primitive = normalize_primitive(
                algorithm, schema_profile=schema_profile)
            if raw["primitive"] in {None, "UNKNOWN"} and algorithm_primitive:
                raw["primitive"] = algorithm_primitive
            elif (algorithm_primitive == "Hybrid"
                  and isinstance(algorithm, str)
                  and re.search(r"(?:MLDSA|ED25519)", algorithm, re.I)):
                raw["primitive"] = "Hybrid"
                raw["mode"] = algorithm
            elif (algorithm_primitive == normalize_primitive(
                    raw.get("primitive"), schema_profile=schema_profile)
                  and algorithm_primitive in PQC_PRIMITIVES):
                raw["mode"] = algorithm
        else:
            raw["primitive"] = algorithm or raw["primitive"]
        raw["mode"] = (
            literals.get("mode") or literals.get("transformation") or raw.get("mode")
        )
        raw["key_size"] = literals.get("key_size") or literals.get("bits")
        raw["curve"] = literals.get("curve")
        if isinstance(algorithm, str) and algorithm.upper() in {"HS256", "HS384", "HS512"}:
            raw["mode"] = algorithm
        parameter_set = literals.get("parameter_set")
        if parameter_set is not None and raw.get("primitive") in {"ML-KEM", "ML-DSA", "SLH-DSA"}:
            prefix = str(raw["primitive"])
            ps = str(parameter_set).upper()
            if ps.startswith(prefix):
                raw["mode"] = ps
            else:
                raw["mode"] = f"{prefix}-{ps}"
        transformation = literals.get("transformation")
        if isinstance(transformation, str) and "/" in transformation:
            parts = transformation.split("/")
            raw["primitive"] = parts[0]
            raw["mode"] = parts[1]
    fact, _ = normalize_fact(raw, schema_profile=schema_profile)
    return {k: v for k, v in fact.items() if v is not None}


def plan_required_gaps(fact: dict[str, Any], ticket: Any, *,
                       schema_profile: str = "legacy") -> list[EvidenceGap]:
    """Deterministic fallback gaps for missing required fields."""
    primitive = fact.get("primitive")
    gaps: list[EvidenceGap] = []
    if primitive is None:
        return [EvidenceGap(field="primitive", gap_type="missing_value",
                            why="primitive is not visible", tool="grep_repo",
                            args={"pattern": "AES|RSA|ECDSA|HMAC|ChaCha20|ML-KEM|ML-DSA",
                                  "max_hits": 20})]
    if _field_required("key_size", primitive, ticket,
                       schema_profile=schema_profile) and fact.get("key_size") is None:
        gaps.append(EvidenceGap(field="key_size", gap_type="missing_value",
                                why="key_size is required for this primitive",
                                tool="lookup_config",
                                args={"key_pattern": "key_size|keySize|key_bits|bits"}))
    if _field_required("curve", primitive, ticket,
                       schema_profile=schema_profile) and fact.get("curve") is None:
        gaps.append(EvidenceGap(field="curve", gap_type="missing_value",
                                why="curve is required for this primitive",
                                tool="trace_symbol_def",
                                args={"symbol": "curve",
                                      "from_file": _get(ticket, "file")}))
    if (schema_profile == "expansion-v1"
            and primitive in EXPANSION_MODE_REQUIRED
            and fact.get("mode") is None):
        gaps.append(EvidenceGap(
            field="mode", gap_type="missing_value",
            why=f"mode/parameter set is required for {primitive}",
            tool="inspect_code_window",
            args={"file": _get(ticket, "file"),
                  "line": int(_get(ticket, "line") or 1), "radius": 45}))
    return gaps


def normalize_crypto_fact(raw: dict[str, Any], *,
                          ticket: Any = None,
                          schema_profile: str = "legacy") -> tuple[dict[str, Any], list[str]]:
    """Normalize the four crypto fields; usage is deliberately not part of it."""
    errors: list[str] = []
    primitive = normalize_primitive(raw.get("primitive"), schema_profile=schema_profile)
    if primitive is None:
        errors.append("primitive is missing or not an allowed value")
    mode = _clean_mode(raw.get("mode"), primitive, schema_profile=schema_profile)
    curve_raw = raw.get("curve")
    if (schema_profile == "expansion-v1" and curve_raw is None
            and primitive in CURVE_REQUIRED):
        # Some providers expose the curve through a mode-like field; accept
        # that only when the value is a recognized curve name.
        curve_raw = raw.get("mode")
    curve = _clean_curve(curve_raw, primitive)
    key_size = _clean_key_size(raw.get("key_size"), primitive,
                               schema_profile=schema_profile)
    if key_size is not None and not _plausible_key_size(
            primitive, key_size, ticket, schema_profile=schema_profile):
        errors.append(f"key_size is not plausible for {primitive}")
        key_size = None

    # Move a curve-looking mode into curve for EC primitives.
    if primitive in CURVE_REQUIRED and curve is None and mode:
        mapped = _clean_curve(mode, primitive)
        if mapped:
            curve, mode = mapped, None

    # Self-named primitives uniquely determine their curve.  Keep the canonical
    # field populated so downstream scoring and the NIST matrix can consume it,
    # and let validate_crypto_fact reuse the primitive EvidenceUnit.
    if primitive in SELF_NAMED_CURVES:
        curve = SELF_NAMED_CURVES[primitive]
        mode = None

    fact = {"primitive": primitive, "mode": mode, "curve": curve,
            "key_size": key_size}

    if primitive in SIZE_REQUIRED and key_size is None:
        errors.append(f"key_size is required for {primitive}")
    if primitive in CURVE_REQUIRED and curve is None:
        errors.append(f"curve is required for {primitive}")
    mode_required = set(PQC_PRIMITIVES)
    if schema_profile == "expansion-v1":
        mode_required |= EXPANSION_MODE_REQUIRED
    if primitive in mode_required and mode is None:
        errors.append(f"mode is required for {primitive}")
    return fact, errors


def normalize_fact(raw: dict[str, Any], *,
                   schema_profile: str = "legacy") -> tuple[dict[str, Any], list[str]]:
    """Legacy full-fact API (crypto + usage); kept for existing tests."""
    fact, errors = normalize_crypto_fact(raw, schema_profile=schema_profile)
    usage = normalize_usage(raw.get("usage"))
    if usage is None:
        errors.append("usage is missing or not an allowed value")
    fact["usage"] = usage
    return fact, errors


def validate_crypto_fact(
    raw: dict[str, Any],
    field_evidence: dict[str, list[str]],
    evidence_by_id: dict[str, EvidenceUnit],
    *,
    ticket: Any = None,
    schema_profile: str = "legacy",
) -> tuple[dict[str, Any], dict[str, list[str]], list[EvidenceGap], list[str]]:
    """Evidence-gate only the crypto fields; usage is resolved separately."""
    fact, errors = normalize_crypto_fact(
        raw, ticket=ticket, schema_profile=schema_profile)
    filtered: dict[str, list[str]] = {}
    gaps: list[EvidenceGap] = []
    dropped: list[str] = []
    derived_self_curve = fact.get("primitive") in SELF_NAMED_CURVES

    for field_name in CRYPTO_FIELDS:
        value = fact.get(field_name)
        if value is None:
            continue
        ids = list(field_evidence.get(field_name) or [])
        if field_name == "curve" and derived_self_curve:
            if not ids:
                ids = list(field_evidence.get("primitive") or [])
            if not ids:
                ids = list(filtered.get("primitive") or [])
        source_ids = [eid for eid in ids
                      if not _is_knowledge_unit(evidence_by_id.get(eid))]
        if source_ids and _ids_support(
                source_ids, field_name, evidence_by_id,
                derived_self_curve=(field_name == "curve" and derived_self_curve)):
            filtered[field_name] = source_ids
            continue
        if field_name in {"primitive", "key_size", "curve"}:
            gaps.append(EvidenceGap(
                field=field_name,
                gap_type="field_not_visible",
                why=f"{field_name} is set but no evidence unit supports it",
            ))
        else:
            fact[field_name] = None
            dropped.append(field_name)

    for error in errors:
        field_name = error.split()[0]
        if field_name not in CRYPTO_FIELDS:
            continue
        if not any(g.field == field_name for g in gaps):
            gaps.append(EvidenceGap(field=field_name, gap_type="invalid_value", why=error))

    clean_gaps: list[EvidenceGap] = []
    seen_fields: set[str] = set()
    for gap in gaps:
        if gap.field in seen_fields:
            continue
        if gap.field in CRYPTO_FIELDS and not _field_applicable(
                gap.field, fact.get("primitive"), schema_profile=schema_profile):
            continue
        seen_fields.add(gap.field)
        clean_gaps.append(gap)
    return fact, filtered, clean_gaps, dropped


def _is_knowledge_unit(unit: Any) -> bool:
    if unit is None:
        return False
    if isinstance(unit, dict):
        return str(unit.get("kind") or "") == "knowledge"
    return str(getattr(unit, "kind", "") or "") == "knowledge"


def _ids_support(ids: list[str], field_name: str, evidence_by_id: dict[str, Any],
                 *, derived_self_curve: bool = False) -> bool:
    for evidence_id in ids:
        unit = evidence_by_id.get(evidence_id)
        if unit is None:
            continue
        # Knowledge evidence is semantic context, never source-code evidence
        # for crypto fact fields.
        if _is_knowledge_unit(unit):
            continue
        if field_name in unit.supports or not unit.supports:
            return True
        if derived_self_curve and "primitive" in unit.supports:
            return True
    return False


def validate_fact(
    raw: dict[str, Any],
    field_evidence: dict[str, list[str]],
    evidence_by_id: dict[str, EvidenceUnit],
    *,
    schema_profile: str = "legacy",
) -> tuple[dict[str, Any], dict[str, list[str]], list[EvidenceGap], list[str]]:
    fact, errors = normalize_fact(raw, schema_profile=schema_profile)
    filtered: dict[str, list[str]] = {}
    gaps: list[EvidenceGap] = []
    dropped: list[str] = []
    derived_self_curve = fact.get("primitive") in SELF_NAMED_CURVES

    for field_name in FACT_FIELDS:
        value = fact.get(field_name)
        if value is None:
            continue
        ids = list(field_evidence.get(field_name) or [])
        if field_name == "curve" and derived_self_curve:
            if not ids:
                ids = list(field_evidence.get("primitive") or [])
            if not ids:
                ids = list(filtered.get("primitive") or [])
        source_ids = [eid for eid in ids
                      if not _is_knowledge_unit(evidence_by_id.get(eid))]
        if source_ids and _ids_support(
                source_ids, field_name, evidence_by_id,
                derived_self_curve=(field_name == "curve" and derived_self_curve)):
            filtered[field_name] = source_ids
            continue
        if field_name in {"primitive", "usage"} or field_name in {"key_size", "curve"}:
            gaps.append(EvidenceGap(
                field=field_name,
                gap_type="field_not_visible",
                why=f"{field_name} is set but no evidence unit supports it",
            ))
        else:
            fact[field_name] = None
            dropped.append(field_name)

    # Missing required fields produce a gap if not already present.
    for error in errors:
        field_name = error.split()[0]
        if not any(g.field == field_name for g in gaps):
            gaps.append(EvidenceGap(field=field_name, gap_type="invalid_value", why=error))

    # Filter gaps to applicable fields and dedupe by field.
    clean_gaps: list[EvidenceGap] = []
    seen_fields: set[str] = set()
    for gap in gaps:
        if gap.field in seen_fields:
            continue
        if gap.field in FACT_FIELDS and not _field_applicable(
                gap.field, fact.get("primitive"), schema_profile=schema_profile):
            continue
        seen_fields.add(gap.field)
        clean_gaps.append(gap)
    return fact, filtered, clean_gaps, dropped


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get(ticket: Any, key: str, default: Any = None) -> Any:
    if isinstance(ticket, dict):
        return ticket.get(key, default)
    return getattr(ticket, key, default)


def _ticket_unresolved_slots(ticket: Any) -> set[str]:
    """Return the candidate's unresolved field names in lowercase."""
    candidate = _get(ticket, "candidate", {}) or {}
    if not isinstance(candidate, dict):
        candidate = (candidate.model_dump()
                     if hasattr(candidate, "model_dump") else {})
    slots: set[str] = set()
    for slot in candidate.get("unresolved_slots") or []:
        name = str(slot or "").strip().lower()
        if name == "usage_role":
            name = "usage"
        if name:
            slots.add(name)
    return slots


def _extract_json(text: str) -> Optional[dict]:
    raw = text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        pass
    start = raw.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escape = False
    for i in range(start, len(raw)):
        ch = raw[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    value = json.loads(raw[start:i + 1])
                    return value if isinstance(value, dict) else None
                except json.JSONDecodeError:
                    return None
    return None


def _normalize_field_evidence(data: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for field_name, value in (data or {}).items():
        if isinstance(value, str):
            out[field_name] = [value]
        elif isinstance(value, list):
            out[field_name] = [str(v) for v in value if v]
    return out


def _parse_usage_candidates(
    payload: dict[str, Any],
    field_evidence: dict[str, list[str]],
) -> list[UsageCandidate]:
    """Parse v7 candidates; convert legacy fact.usage into a candidate.

    Legacy usage is deliberately *not* accepted as a fact. It becomes a
    candidate with cue=legacy_fact_usage and must be resolved later.
    """
    raw = payload.get("usage_candidates")
    if isinstance(raw, dict):
        raw = [raw]
    out: list[UsageCandidate] = []
    seen: set[str] = set()
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                usage = normalize_usage(item)
                evidence_ids: list[str] = []
                confidence = 0.0
                cue = ""
            elif isinstance(item, dict):
                usage = normalize_usage(item.get("usage"))
                ids = item.get("evidence_ids") or item.get("evidence") or []
                if isinstance(ids, str):
                    ids = [ids]
                evidence_ids = [str(x) for x in ids if x]
                try:
                    confidence = max(0.0, min(1.0, float(item.get("confidence") or 0.0)))
                except (TypeError, ValueError):
                    confidence = 0.0
                cue = str(item.get("cue") or "")
            else:
                continue
            if usage is None or usage in seen:
                continue
            seen.add(usage)
            out.append(UsageCandidate(usage, evidence_ids, confidence, cue))
            if len(out) >= 3:
                break

    legacy_usage = normalize_usage((payload.get("fact") or {}).get("usage"))
    if legacy_usage and legacy_usage not in seen:
        legacy_ids = [str(x) for x in (field_evidence.get("usage") or []) if x]
        out.append(UsageCandidate(
            legacy_usage, legacy_ids, confidence=0.3,
            cue="legacy_fact_usage", legacy=True,
        ))
    return out[:3]


def _default_task_args(tool: str, gap: EvidenceGap, ticket: Any) -> dict[str, Any]:
    file = _get(ticket, "file")
    line = int(_get(ticket, "line") or 1)
    if tool == "inspect_code_window":
        return {"file": file, "line": line, "radius": 25}
    if tool == "lookup_config":
        return {"key_pattern": "key_size|keySize|key_bits|bits|curve|mode|algorithm"}
    if tool == "trace_symbol_def":
        return {"symbol": gap.field or "curve", "from_file": file}
    if tool == "find_calls":
        candidate = _get(ticket, "candidate", {}) or {}
        return {"symbol": candidate.get("call") or gap.field}
    if tool == "grep_repo":
        return {"pattern": gap.field or "AES|RSA|ECDSA|HMAC|ML-KEM|ML-DSA", "max_hits": 20}
    if tool == "lookup_knowledge":
        candidate = _get(ticket, "candidate", {}) or {}
        call = candidate.get("call") if isinstance(candidate, dict) else ""
        primitive = candidate.get("primitive") if isinstance(candidate, dict) else ""
        query = str(call or file or gap.field or "")
        context = {
            "calls": [str(call)] if call else [],
            "context": " ".join(str(x) for x in [gap.why, gap.field, primitive, call] if x),
        }
        return {"query": query, "kind": "any", "context": context, "top_k": 3}
    return {}


def _forced_diagnostic_args(tool: str, ticket: Any) -> dict[str, Any]:
    """Args for the explicit, default-off forced-tool diagnostic only."""
    if tool == "trace_symbol_def":
        candidate = _get(ticket, "candidate", {}) or {}
        if not isinstance(candidate, dict):
            candidate = candidate.model_dump()
        call = str(candidate.get("call") or "")
        parts = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", call)
        symbol = parts[-1] if parts else "encode"
        return {"symbol": symbol, "from_file": _get(ticket, "file")}
    if tool == "inspect_code_window":
        return {
            "file": _get(ticket, "file"),
            "line": int(_get(ticket, "line") or 1),
            "radius": 45,
        }
    return {}


def _template_tools(templates: Any, field: str) -> list[str]:
    if isinstance(templates, dict):
        raw = templates.get(field) or templates.get("*") or []
    elif isinstance(templates, list):
        raw = templates
    else:
        raw = []
    return [tool for tool in raw if tool in ALLOWED_TOOLS]


def _configure_gap(gap: EvidenceGap, ticket: Any, templates: Any,
                   from_file_required: bool) -> None:
    """Apply scaffold S0/S2 task templates without executing code."""
    opts = _template_tools(templates, gap.field)
    if opts and (not gap.tool or gap.tool not in ALLOWED_TOOLS or gap.tool not in opts):
        gap.tool = opts[0]
        gap.args = _default_task_args(gap.tool, gap, ticket)
    if gap.tool and gap.tool not in ALLOWED_TOOLS:
        gap.tool = None
    if from_file_required and gap.tool in {"trace_symbol_def", "inspect_code_window"}:
        if gap.tool == "trace_symbol_def":
            gap.args.setdefault("from_file", _get(ticket, "file"))
        else:
            gap.args.setdefault("file", _get(ticket, "file"))


_CONST_RE = re.compile(r"\b[A-Z][A-Z0-9_]{3,}\b")
_CONST_STOP = {
    "AES", "RSA", "DSA", "DH", "HMAC", "SHA", "CTR", "GCM", "EC", "PBE",
    "NONE", "UTF", "TRUE", "FALSE", "NULL", "JAVA", "HTTP", "HTTPS",
    "TLS", "SSH", "JWT", "JWS", "JWE", "JSON", "BASE64", "PKCS",
}

_NO_RESULT = {
    "(definition not found)",
    "(no call sites)",
    "(config key not found)",
    "(no hits)",
    "(no knowledge hits)",
}

_ALTERNATE_TOOLS = {
    "lookup_config": ["inspect_code_window", "trace_symbol_def"],
    "find_calls": ["inspect_code_window"],
    "trace_symbol_def": ["inspect_code_window"],
    "grep_repo": ["inspect_code_window"],
    "inspect_code_window": ["grep_repo"],
}

_FIELD_HYPOTHESIS_ORDER = {
    "usage": [
        ("find_calls", "usage_callers"),
        ("inspect_code_window", "usage_window"),
        ("grep_repo", "usage_context"),
    ],
    "key_size": [
        ("lookup_config", "key_size_config"),
        ("inspect_code_window", "key_size_window"),
        ("trace_symbol_def", "key_size_symbol"),
    ],
    "curve": [
        ("inspect_code_window", "curve_window"),
        ("trace_symbol_def", "curve_symbol"),
        ("grep_repo", "curve_context"),
    ],
    "mode": [
        ("inspect_code_window", "mode_window"),
        ("trace_symbol_def", "mode_symbol"),
        ("grep_repo", "mode_context"),
    ],
    "primitive": [
        ("inspect_code_window", "primitive_window"),
        ("grep_repo", "primitive_context"),
        ("find_calls", "primitive_callers"),
    ],
}

_FIELD_GREP_PATTERNS = {
    "key_size": "key_size|keySize|key_bits|bits|KEY.*LEN|MODULUS",
    "curve": "curve|secp|P-256|P256|LENGTH_EC_FP|ECNamedCurve|ECParameter",
    "mode": "ML-KEM[-_]?768|ML-DSA[-_]?65|MLKEM|MLDSA|parameter.?set|mode",
    "primitive": "AES|RSA|ECDSA|HMAC|ML-KEM|ML-DSA",
    "usage": "sign|verify|encrypt|decrypt|keyagreement|keyAgreement|jwt|jws",
}


def _constant_symbols(text: str, field: str = "", primitive: str = "",
                      limit: int = 2) -> list[str]:
    """Pick constants likely to carry the missing field, not just the first ones."""
    keywords = {
        "key_size": ("BIT", "SIZE", "LEN", "LENGTH", "KEY", "STRENGTH", "MODULUS"),
        "curve": ("CURVE", "SECP", "ECC", "EC", "PARAM"),
    }.get(field, ())
    demote = ("PRIVATE", "MINIMUM", "EXPONENT", "IV", "BLOCK", "NONCE", "TAG", "SALT")
    seen: list[str] = []
    scored: list[tuple[int, int, str]] = []
    for pos, match in enumerate(_CONST_RE.finditer(text or "")):
        name = match.group(0)
        if name in _CONST_STOP or name in seen:
            continue
        seen.append(name)
        if field == "key_size" and any(
                word in name for word in ("IV", "BLOCK", "NONCE", "TAG", "SALT", "BYTE_LENGTH")):
            if not any(kw in name for kw in ("KEY", "BITS", "MODULUS")):
                continue
        score = sum(1 for kw in keywords if kw in name)
        if any(word in name for word in demote):
            score -= 3
        if field == "key_size" and primitive in {"RSA", "DSA", "DH"} and "MODULUS" in name:
            score += 5
        scored.append((-score, pos, name))
    scored.sort()
    return [name for _, _, name in scored[:limit]]


def _alternate_tool(tool: str) -> Optional[str]:
    for candidate in _ALTERNATE_TOOLS.get(tool, []):
        if candidate in ALLOWED_TOOLS:
            return candidate
    return None


def _hypothesis_args(tool: str, gap: EvidenceGap, ticket: Any) -> dict[str, Any]:
    args = dict(_default_task_args(tool, gap, ticket))
    if tool == "grep_repo":
        args["pattern"] = _FIELD_GREP_PATTERNS.get(gap.field, gap.field or "AES|RSA")
        args["max_hits"] = 20
    elif tool == "inspect_code_window":
        args.setdefault("file", _get(ticket, "file"))
    elif tool == "trace_symbol_def":
        args.setdefault("from_file", _get(ticket, "file"))
    return args


def _hypothesis_plans_for_gap(
    gap: EvidenceGap,
    ticket: Any,
    evidence: list[Any],
    *,
    k: int,
    prefix: str,
    gap_task_templates: Any,
    from_file_required: bool,
    primitive: Optional[str],
) -> list[HypothesisPlan]:
    """Create up to K distinct executable evidence-acquisition plans."""
    configured = EvidenceGap(
        field=gap.field, gap_type=gap.gap_type, why=gap.why,
        tool=gap.tool, args=dict(gap.args or {}),
    )
    _configure_gap(configured, ticket, gap_task_templates, from_file_required)

    candidates: list[HypothesisPlan] = []
    seen: set[str] = set()

    def add(tool: Optional[str], strategy: str, args: Optional[dict[str, Any]] = None) -> None:
        if not tool or tool not in ALLOWED_TOOLS:
            return
        plan_args = dict(args) if args else _hypothesis_args(tool, configured, ticket)
        if from_file_required and tool == "inspect_code_window":
            plan_args.setdefault("file", _get(ticket, "file"))
        elif from_file_required and tool == "trace_symbol_def":
            plan_args.setdefault("from_file", _get(ticket, "file"))
        key = json.dumps({"tool": tool, "args": plan_args}, sort_keys=True)
        if key in seen:
            return
        seen.add(key)
        candidates.append(HypothesisPlan(
            hypothesis_id=f"{prefix}_h{len(candidates) + 1}",
            gap_field=gap.field,
            strategy=strategy,
            tool=tool,
            args=plan_args,
            expected_support=[gap.field],
            cost_budget=1,
        ))

    if configured.tool:
        add(configured.tool, "configured_gap_path", configured.args)

    raw_text = "\n".join(
        str(getattr(unit, "raw_code", "") or "")
        for unit in evidence[-4:]
        if str(getattr(unit, "source_tool", "") or "") != "repo_map"
    )
    for symbol in _constant_symbols(raw_text, field=gap.field,
                                    primitive=primitive or "", limit=1):
        add("trace_symbol_def", f"trace_constant_{symbol}", {
            "symbol": symbol,
            "from_file": _get(ticket, "file"),
        })
    for tool, strategy in _FIELD_HYPOTHESIS_ORDER.get(gap.field, []):
        add(tool, strategy)
    for tool in _template_tools(gap_task_templates, gap.field):
        add(tool, f"template_{tool}")
    for tool in _ALTERNATE_TOOLS.get(configured.tool or "", []):
        add(tool, f"alternate_{tool}")
    add("grep_repo", "fallback_grep")
    return candidates[:max(1, int(k))]


def _scope_file_line(args: dict[str, Any], ticket: Any) -> tuple[str, int, int]:
    file = str(args.get("file") or _get(ticket, "file") or "")
    line = int(args.get("line") or _get(ticket, "line") or 1)
    radius = int(args.get("radius") or 0)
    return file, max(1, line - radius), line + radius


def _modulus_bits(text: str) -> Optional[int]:
    patterns = [
        r'new\s+BigInteger\s*\(\s*"([0-9A-Fa-f]+)"\s*,\s*16\s*\)',
        r'=\s*"([0-9A-Fa-f]{64,})"',
    ]
    for pattern in patterns:
        match = re.search(pattern, text or "", re.S)
        if not match:
            continue
        try:
            return int(match.group(1), 16).bit_length()
        except ValueError:
            continue
    return None


def _make_unit(evidence_id: str, gap: EvidenceGap, observation: str, ticket: Any, source_tool: str) -> EvidenceUnit:
    file, start, end = _scope_file_line(gap.args, ticket)
    first = next((ln.strip() for ln in observation.splitlines() if ln.strip()), "(no output)")
    if gap.tool == "trace_symbol_def":
        match = re.match(r"^([^:\n]+):(\d+):", observation)
        if match:
            file = match.group(1)
            start = end = int(match.group(2))
    if gap.tool == "trace_symbol_def" and gap.field == "key_size":
        bits = _modulus_bits(observation)
        if bits:
            first = f"MODULUS bit length = {bits} bits"
    return EvidenceUnit(
        evidence_id=evidence_id,
        kind="call" if gap.gap_type in {"missing_caller", "missing_alias"} else "local",
        summary=first[:240],
        file_path=file,
        start_line=start,
        end_line=end,
        raw_code=observation[:6000],
        source_tool=source_tool,
        supports=list(gap.supports) if gap.supports else ([gap.field] if gap.field else []),
        confidence=0.6,
    )


# ---------------------------------------------------------------------------
# Knowledge helpers
# ---------------------------------------------------------------------------


def _knowledge_query_args(
    ticket: Any,
    map_context: dict[str, Any],
    preview: str,
    seed: dict[str, Any],
    *,
    top_k: int,
    kind: str = "any",
) -> dict[str, Any]:
    query = build_ticket_query(ticket, preview, map_context, seed, radius=5)
    return {
        "query": query.query_text,
        "kind": kind or "any",
        "context": query.to_context(),
        "top_k": int(top_k or 0),
    }


def _parse_knowledge_hits(observation: str) -> list[KnowledgeEvidence]:
    try:
        payload = json.loads(observation)
    except (TypeError, ValueError, json.JSONDecodeError):
        return []
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list):
        return []
    out: list[KnowledgeEvidence] = []
    for item in payload:
        if not isinstance(item, dict) or not item.get("kb_id"):
            continue
        try:
            out.append(KnowledgeEvidence.from_dict(item))
        except Exception:
            continue
    return out


def _attach_knowledge_hit(
    hit: KnowledgeEvidence,
    knowledge_evidence: list[KnowledgeEvidence],
    known_kb_ids: set[str],
    knowledge_base: Optional[KnowledgeBase] = None,
) -> bool:
    if not isinstance(hit, KnowledgeEvidence) or hit.kb_id in known_kb_ids:
        return False
    if knowledge_base is not None:
        # Re-verify even if the serialized hit says verified=True.
        result = knowledge_base.verify_evidence(hit)
        if not result.passed:
            return False
        hit.verified = True
    hit.evidence_id = f"ev_kb_{len(knowledge_evidence) + 1}"
    known_kb_ids.add(hit.kb_id)
    knowledge_evidence.append(hit)
    return True


def _make_healing_gap(field: str, ticket: Any) -> EvidenceGap:
    """Create an executable gap after a knowledge-only crypto citation."""
    file_rel = _get(ticket, "file")
    line = int(_get(ticket, "line") or 1)
    return EvidenceGap(
        field=field,
        gap_type="knowledge_only_citation",
        why=(f"{field} cites only knowledge evidence or a non-source id; "
             f"inspect the source and cite a source EvidenceUnit"),
        tool="inspect_code_window",
        args={"file": file_rel, "line": line, "radius": 25},
    )


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------


def run_s0(
    ticket: Any,
    repo_root: str | Path,
    model: Any,
    *,
    constructor_model: Any = None,
    max_rounds: int = MAX_ROUNDS,
    max_tool_calls: int = 8,
    max_tasks_per_round: int = MAX_GAP_TASKS_PER_ROUND,
    gap_task_templates: Any = None,
    from_file_required: bool = False,
    retry_alternate_tool: bool = False,
    require_inspect_on_required_gap: bool = False,
    trace_constants: bool = False,
    trace_modulus: bool = False,
    trace_recursive_constants: bool = False,
    multi_hypothesis: bool = False,
    hypothesis_k: int = 3,
    repository_map: Optional[RepoMap] = None,
    knowledge_base: Optional[KnowledgeBase] = None,
    knowledge_top_k: int = 3,
    knowledge_kind: str = "any",
    usage_resolver: str = "legacy",
    usage_recall_threshold: float = DEFAULT_RECALL_THRESHOLD,
    max_usage_gaps: int = 2,
    experience_hints: Optional[Iterable[dict[str, Any]]] = None,
    experience_route_policy: str = "legacy",
    forced_diagnostic_tool: Optional[str] = None,
    schema_profile: str = "legacy",
) -> S0Result:
    if schema_profile not in SUPPORTED_SCHEMA_PROFILES:
        raise ValueError(f"unsupported schema_profile: {schema_profile!r}")
    if usage_resolver not in {"legacy", "evidence_v2"}:
        raise ValueError(f"unsupported usage_resolver: {usage_resolver!r}")
    if experience_route_policy not in {"legacy", "p0_guard_v1"}:
        raise ValueError(
            f"unsupported experience_route_policy: {experience_route_policy!r}")
    usage_recall_threshold = max(0.0, min(1.0, float(usage_recall_threshold)))
    max_usage_gaps = max(0, int(max_usage_gaps))
    hypothesis_k = max(1, min(int(hypothesis_k), 4))
    if forced_diagnostic_tool is not None:
        forced_diagnostic_tool = str(forced_diagnostic_tool).strip().lower()
        if forced_diagnostic_tool in {"", "none", "off"}:
            forced_diagnostic_tool = None
        elif forced_diagnostic_tool not in FORCED_DIAGNOSTIC_TOOLS:
            raise ValueError(
                f"unsupported forced_diagnostic_tool: {forced_diagnostic_tool!r}")
    p0_route_policy = experience_route_policy == "p0_guard_v1"
    retrieved_experience_hints = list(experience_hints or [])
    ticket_dict = (ticket if isinstance(ticket, dict)
                   else ticket.model_dump() if hasattr(ticket, "model_dump") else {})
    experience_hints = retrieved_experience_hints
    structurally_filtered_route_ids: list[str] = []
    if p0_route_policy and experience_hints:
        kept_hints = []
        for item in experience_hints:
            if (item.get("asset_type") == "tool_route"
                    and not tool_route_trigger_matches(item, ticket_dict)):
                structurally_filtered_route_ids.append(
                    str(item.get("asset_id") or ""))
                continue
            kept_hints.append(item)
        experience_hints = kept_hints
    rendered_experience = (render_experience_hints(
        experience_hints, ticket=ticket_dict)
                           if experience_hints else [])
    experience_audit = ({
        "retrieved_count": len(retrieved_experience_hints),
        "retrieved_asset_ids": [str(item.get("asset_id") or "")
                                for item in retrieved_experience_hints],
        "injected_count": len(rendered_experience),
        "injected_asset_ids": [str(item.get("id") or "")
                               for item in rendered_experience],
        "routes_applied": [],
        "delivery": (S0_EXPERIENCE_HINT_DELIVERY if rendered_experience
                     else "programmatic_only"),
    } if retrieved_experience_hints else {})
    if p0_route_policy and experience_audit:
        experience_audit["route_policy"] = experience_route_policy
        experience_audit["structurally_filtered_route_ids"] = (
            structurally_filtered_route_ids)
        experience_audit["route_guard_blocks"] = []
    box = Toolbox(repo_root, max_calls=max_tool_calls,
                  knowledge_base=knowledge_base)
    repo_map = repository_map or RepoMap(repo_root)

    file_rel = _get(ticket, "file")
    line = int(_get(ticket, "line"))
    preview = box.preview(file_rel, line, radius=25)

    evidence: list[Any] = [
        EvidenceUnit(
            evidence_id="ev_0",
            kind="local",
            summary="initial candidate window",
            file_path=str(file_rel),
            start_line=max(1, line - 25),
            end_line=line + 25,
            raw_code=preview,
            source_tool="preview",
            supports=list(CRYPTO_FIELDS),
            confidence=0.4,
        )
    ]
    map_context = {
        "imports": repo_map.imports_for(file_rel),
        "classes": repo_map.classes_for(file_rel),
        "enclosing_scope": repo_map.enclosing_scope(file_rel, line),
        "callers": repo_map.callers(str(_get(ticket, "candidate", {}).get("call") or "")),
        "config_keys": repo_map.config_keys(),
    }
    evidence.append(EvidenceUnit(
        evidence_id="ev_1", kind="structural",
        summary="repository map and config index",
        file_path=str(file_rel), start_line=1, end_line=1,
        raw_code=json.dumps(map_context, ensure_ascii=False)[:2000],
        source_tool="repo_map", supports=[], confidence=0.3,
    ))
    # Protocol/usage context is verifier-only. Keep it out of the repo-map
    # EvidenceUnit and prompt so legacy runs stay byte-for-byte reproducible.
    usage_map_context = dict(map_context)
    usage_map_context["protocol_usage"] = repo_map.protocol_usage_context(file_rel, line)

    gaps: list[EvidenceGap] = []
    seed = seed_fact(ticket, schema_profile=schema_profile)
    fact: dict[str, Any] = {}
    field_evidence: dict[str, list[str]] = {}
    usage_candidates: list[UsageCandidate] = []
    usage_resolution: Optional[UsageResolution] = None
    usage_decision: Optional[UsageEvidenceDecision] = None
    usage_audit: dict[str, Any] = {}
    knowledge_evidence: list[KnowledgeEvidence] = []
    known_kb_ids: set[str] = set()
    knowledge_only_citations: set[str] = set()
    healed_gaps: set[str] = set()
    rounds = 0
    feedback: list[str] = []
    attempted: set[str] = set()
    hypothesis_rounds: list[dict[str, Any]] = []
    if knowledge_base is not None and knowledge_top_k > 0:
        kb_args = _knowledge_query_args(
            ticket, map_context, preview, seed,
            top_k=knowledge_top_k, kind=knowledge_kind)
        for hit in knowledge_base.lookup(
                query=kb_args["query"], kind=kb_args["kind"],
                context=kb_args["context"], top_k=kb_args["top_k"]):
            _attach_knowledge_hit(
                hit, knowledge_evidence, known_kb_ids, knowledge_base)
    seen_units: set[tuple[str, str, int, str]] = {
        (u.source_tool, u.file_path, u.start_line, u.summary)
        for u in evidence if isinstance(u, EvidenceUnit)
    }

    diagnostic_audit: dict[str, Any] = {}
    if forced_diagnostic_tool:
        diag_args = _forced_diagnostic_args(forced_diagnostic_tool, ticket)
        diagnostic_audit = {
            "enabled": True,
            "tool": forced_diagnostic_tool,
            "args": diag_args,
            "executed": False,
            "evidence_id": None,
            "support_scope": "diagnostic_all_crypto_fields",
        }
        try:
            observation = box.call(forced_diagnostic_tool, diag_args)
        except (BudgetExceeded, ToolError) as exc:
            observation = f"ERROR: {exc}"
            diagnostic_audit["error"] = str(exc)
        diagnostic_audit["tool_calls"] = len(box.calls)
        diagnostic_audit["observation_nonempty"] = bool(observation.strip())
        if (observation and not observation.startswith("ERROR:")
                and observation.strip() not in {"(no hits)", "(definition not found)"}):
            file_path = str(diag_args.get("file") or file_rel)
            start_line = int(diag_args.get("line") or line)
            match = re.match(r"^([^:\n]+):(\d+):", observation)
            if match:
                file_path = match.group(1)
                start_line = int(match.group(2))
            unit = EvidenceUnit(
                evidence_id=f"ev_{len(evidence)}",
                kind="diagnostic",
                summary=next(
                    (ln.strip() for ln in observation.splitlines() if ln.strip()),
                    "(no output)",
                )[:240],
                file_path=file_path,
                start_line=start_line,
                end_line=start_line,
                raw_code=observation[:6000],
                source_tool=forced_diagnostic_tool,
                supports=list(CRYPTO_FIELDS),
                confidence=0.6,
            )
            evidence.append(unit)
            seen_units.add((
                unit.source_tool, unit.file_path, unit.start_line, unit.summary))
            diagnostic_audit["executed"] = True
            diagnostic_audit["evidence_id"] = unit.evidence_id

    pre_abstain_attempted = False
    pre_resolution_attempted = False
    p0_route_events = 0

    def _p0_hint_expected(hint: dict[str, Any], field_name: str) -> bool:
        if not p0_route_policy:
            return True
        action = hint.get("action") or {}
        return field_name in (action.get("expected_support") or [])

    def _p0_route_budget_available() -> bool:
        return not p0_route_policy or p0_route_events < 1

    def _p0_route_outcome_guard_ok() -> bool:
        if not p0_route_policy or not experience_audit.get("routes_applied"):
            return True
        reason: Optional[str] = None
        primitive = fact.get("primitive")
        if primitive in {None, "UNKNOWN"}:
            reason = "primitive is missing or UNKNOWN after route evidence"
        else:
            for field_name in CRYPTO_FIELDS:
                if field_name == "primitive":
                    continue
                if not _field_applicable(
                        field_name, primitive, schema_profile=schema_profile):
                    continue
                if (_field_required(
                        field_name, primitive, ticket,
                        schema_profile=schema_profile)
                        and fact.get(field_name) is None):
                    reason = f"required field {field_name} is null after route"
                    break
        if reason is None:
            applied_ids = {
                str(item.get("asset_id") or "")
                for item in experience_audit.get("routes_applied") or []
            }
            expected_fields: list[str] = []
            for hint in experience_hints:
                if str(hint.get("asset_id") or "") not in applied_ids:
                    continue
                action = hint.get("action") or {}
                for field_name in action.get("expected_support") or []:
                    name = str(field_name)
                    if name not in expected_fields:
                        expected_fields.append(name)
            for field_name in expected_fields:
                if field_name in CRYPTO_FIELDS:
                    if fact.get(field_name) is None:
                        reason = (
                            f"route expected field {field_name} is null")
                        break
                    if not (field_evidence.get(field_name) or []):
                        reason = (
                            f"route expected field {field_name} lacks field_evidence")
                        break
                elif field_name == "usage":
                    usage_value = str(fact.get("usage") or "").strip().lower()
                    if usage_value in {"", "unknown", "manual_review"}:
                        reason = "route expected usage is unresolved"
                        break
        if reason is None:
            return True
        blocks = experience_audit.setdefault("route_guard_blocks", [])
        if reason not in blocks:
            blocks.append(reason)
        return False

    def _try_pre_abstain_route(round_number: int) -> bool:
        """Use one explicitly enabled tool route before accepting an early abstain."""
        nonlocal pre_abstain_attempted, p0_route_events
        if (pre_abstain_attempted or not experience_hints or box.calls
                or round_number >= max_rounds
                or not _p0_route_budget_available()):
            return False
        p0_missing = (ticket_missing_fields(ticket_dict)
                      if p0_route_policy else None)
        allowed_gap_fields = set(CRYPTO_FIELDS) | {"usage"}
        for hint in experience_hints:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_abstain")):
                continue
            when_gap = action.get("when_gap")
            gap_field = (when_gap[0] if isinstance(when_gap, list) and when_gap
                         else when_gap)
            if gap_field not in allowed_gap_fields:
                continue
            if p0_route_policy:
                if gap_field not in p0_missing:
                    continue
                if not _p0_hint_expected(hint, str(gap_field)):
                    continue
            route_gap = EvidenceGap(
                field=str(gap_field),
                gap_type="pre_abstain_route",
                why="pre-abstain evidence acquisition",
                tool=None,
                args={},
            )
            applied = apply_experience_tool_routes(
                [route_gap], [hint], ticket_dict, only_missing=True)
            if not applied or route_gap.tool not in ALLOWED_TOOLS:
                continue
            pre_abstain_attempted = True
            key = json.dumps({
                "field": route_gap.field,
                "tool": route_gap.tool,
                "args": route_gap.args,
            }, sort_keys=True)
            if key in attempted:
                return False
            attempted.add(key)
            try:
                observation = box.call(route_gap.tool, route_gap.args)
            except (BudgetExceeded, ToolError) as exc:
                observation = f"ERROR: {exc}"
            if (not observation or observation.startswith("ERROR:")
                    or observation.strip() in _NO_RESULT):
                return False
            evidence_id = f"ev_{len(evidence)}"
            unit = _make_unit(
                evidence_id, route_gap, observation, ticket, route_gap.tool)
            identity = (
                unit.source_tool, unit.file_path, unit.start_line, unit.summary)
            if identity in seen_units:
                return False
            seen_units.add(identity)
            evidence.append(unit)
            experience_audit["routes_applied"].append({
                **applied[0],
                "phase": "pre_abstain",
                "round": round_number,
            })
            if p0_route_policy:
                p0_route_events += 1
            return True
        return False

    def _try_pre_resolution_route(payload: dict[str, Any], round_number: int) -> bool:
        """Run an explicitly enabled route before accepting a null optional field."""
        nonlocal pre_resolution_attempted, p0_route_events
        if (pre_resolution_attempted or not experience_hints or box.calls
                or round_number >= max_rounds or payload.get("gaps")
                or not _p0_route_budget_available()):
            return False
        p0_missing = (ticket_missing_fields(ticket_dict)
                      if p0_route_policy else None)
        raw_fact = dict(payload.get("fact") or {})
        primitive = normalize_primitive(
            raw_fact.get("primitive"), schema_profile=schema_profile)
        allowed_pre_fields = set(CRYPTO_FIELDS) | {"usage"}
        for hint in experience_hints:
            action = hint.get("action") or {}
            if (hint.get("asset_type") != "tool_route"
                    or not action.get("allow_pre_resolution")):
                continue
            when_gap = action.get("when_gap")
            fields = when_gap if isinstance(when_gap, list) else [when_gap]
            for raw_field in fields:
                field = str(raw_field or "")
                if field not in allowed_pre_fields:
                    continue
                if p0_route_policy:
                    # Broad usage pre-resolution caused most of the v5
                    # non-under perturbations; P0 disables it entirely.
                    if field == "usage":
                        continue
                    if field not in p0_missing:
                        continue
                    if not _p0_hint_expected(hint, field):
                        continue
                if field == "usage":
                    usage_value = str(
                        raw_fact.get("usage") or "").strip().lower()
                    if usage_value not in {"", "unknown"}:
                        continue
                    if not primitive or str(primitive).upper() == "UNKNOWN":
                        continue
                else:
                    if raw_fact.get(field) is not None:
                        continue
                    if (field != "primitive"
                            and not _field_applicable(
                                field, primitive,
                                schema_profile=schema_profile)):
                        continue
                    if (field != "primitive"
                            and not _field_required(
                                field, primitive, ticket,
                                schema_profile=schema_profile)
                            and field not in _ticket_unresolved_slots(ticket)):
                        # Do not spend a pre-resolution call on an optional
                        # field (for example HMAC mode/key_size when the
                        # candidate never marked it unresolved).
                        continue
                route_gap = EvidenceGap(
                    field=field,
                    gap_type="pre_resolution_route",
                    why="pre-resolution evidence acquisition for a missing field",
                    tool=None,
                    args={},
                )
                applied = apply_experience_tool_routes(
                    [route_gap], [hint], ticket_dict, only_missing=True)
                if not applied or route_gap.tool not in ALLOWED_TOOLS:
                    continue
                pre_resolution_attempted = True
                key = json.dumps({
                    "field": route_gap.field,
                    "tool": route_gap.tool,
                    "args": route_gap.args,
                }, sort_keys=True)
                if key in attempted:
                    return False
                attempted.add(key)
                try:
                    observation = box.call(route_gap.tool, route_gap.args)
                except (BudgetExceeded, ToolError) as exc:
                    observation = f"ERROR: {exc}"
                if (not observation or observation.startswith("ERROR:")
                        or observation.strip() in _NO_RESULT):
                    return False
                evidence_id = f"ev_{len(evidence)}"
                unit = _make_unit(
                    evidence_id, route_gap, observation, ticket, route_gap.tool)
                identity = (
                    unit.source_tool, unit.file_path, unit.start_line, unit.summary)
                if identity in seen_units:
                    return False
                seen_units.add(identity)
                evidence.append(unit)
                experience_audit["routes_applied"].append({
                    **applied[0],
                    "phase": "pre_resolution",
                    "round": round_number,
                })
                if p0_route_policy:
                    p0_route_events += 1
                return True
        return False

    def _result(status: str, reason: Optional[str] = None) -> S0Result:
        knowledge_audit = {
            "n_hits": len(knowledge_evidence),
            "kb_ids": [k.kb_id for k in knowledge_evidence],
            "knowledge_only_citations": sorted(knowledge_only_citations),
            "healed_gaps": sorted(healed_gaps),
        }
        return S0Result(
            status, fact, field_evidence, evidence, gaps, rounds, len(box.calls), reason,
            crypto_fact={k: fact.get(k) for k in CRYPTO_FIELDS},
            usage_candidates=list(usage_candidates),
            usage_resolution=usage_resolution,
            knowledge_hints=list(knowledge_evidence),
            knowledge_audit=knowledge_audit,
            hypothesis_audit={
                "enabled": bool(multi_hypothesis),
                "k": hypothesis_k,
                "rounds": hypothesis_rounds,
            },
            usage_audit=dict(usage_audit),
            experience_audit=dict(experience_audit),
            diagnostic_audit=dict(diagnostic_audit),
        )

    for rounds in range(1, max_rounds + 1):
        evidence_by_id = {unit.evidence_id: unit for unit in evidence}
        messages = build_messages(ticket, map_context, evidence, feedback=feedback, seed=seed,
                                  knowledge_enabled=knowledge_base is not None,
                                  knowledge_hints=knowledge_evidence,
                                  experience_hints=experience_hints,
                                  schema_profile=schema_profile)
        raw = model.generate(messages)
        payload = _extract_json(raw)
        if payload is None:
            return _result("abstain", "synthesis returned invalid JSON")

        if payload.get("resolution") not in {"Abstain", "Failed_Evidence"}:
            if _try_pre_resolution_route(payload, rounds):
                feedback = [
                    "A pre-resolution tool route retrieved evidence for a missing field; "
                    "re-synthesize and cite the new evidence before resolving."
                ]
                continue

        if payload.get("resolution") in {"Abstain", "Failed_Evidence"}:
            if _try_pre_abstain_route(rounds):
                feedback = [
                    "A pre-abstain tool route retrieved evidence; "
                    "re-synthesize from the new evidence before abstaining."
                ]
                continue
            # One challenge: if the locator gives a seed and a targeted task is
            # possible, do not accept a premature abstain; try the gaps first.
            if rounds == 1 and seed:
                seeded_gaps = plan_required_gaps(
                    seed, ticket, schema_profile=schema_profile)
                if seeded_gaps:
                    payload = {
                        "fact": seed,
                        "field_evidence": {k: ["ev_0"] for k in seed},
                        "gaps": [g.to_dict() for g in seeded_gaps],
                    }
                    feedback = ["The model abstained before trying a tool; investigate these gaps first."]
                else:
                    return _result("abstain", payload.get("abstain_reason") or "synthesis abstained")
            else:
                if (rounds > 1
                        and usage_resolver == "evidence_v2"
                        and not _test_vector_rule(ticket, schema_profile)
                        and fact.get("primitive") not in {None, "UNKNOWN"}
                        and not plan_required_gaps(
                            fact, ticket, schema_profile=schema_profile)):
                    usage_decision = resolve_usage_evidence(
                        ticket, fact, usage_candidates, evidence,
                        map_context=usage_map_context,
                        knowledge_evidence=knowledge_evidence,
                        recall_threshold=usage_recall_threshold,
                        enable_capability_probe=(
                            schema_profile == "expansion-v1"),
                    )
                    usage_resolution = usage_decision.resolution
                    usage_audit = usage_decision.to_audit()
                    fact["usage"] = usage_resolution.value or "Unknown"
                    if usage_decision.status == "resolved":
                        if not _p0_route_outcome_guard_ok():
                            return _result(
                                "abstain",
                                "route outcome guard blocked acceptance")
                        return _result("accepted", None)
                    if not _p0_route_outcome_guard_ok():
                        return _result(
                            "abstain",
                            "route outcome guard blocked acceptance")
                    return _result(
                        "accepted",
                        payload.get("abstain_reason")
                        or "model abstained with unresolved usage evidence",
                    )
                return _result("abstain", payload.get("abstain_reason") or "synthesis abstained")

        raw_fact = dict(payload.get("fact") or {})
        if not raw_fact:
            raw_fact = dict(seed)
        raw_field_evidence = _normalize_field_evidence(payload.get("field_evidence") or {})
        model_gaps = [EvidenceGap.from_dict(g) for g in (payload.get("gaps") or []) if isinstance(g, dict)]
        healing_by_field: dict[str, EvidenceGap] = {}
        if knowledge_evidence:
            knowledge_ids = {k.evidence_id for k in knowledge_evidence}
            for field_name in CRYPTO_FIELDS:
                if raw_fact.get(field_name) is None:
                    continue
                raw_ids = raw_field_evidence.get(field_name) or []
                if not raw_ids:
                    continue
                source_ids = [
                    eid for eid in raw_ids
                    if eid in evidence_by_id and not _is_knowledge_unit(evidence_by_id.get(eid))
                ]
                if source_ids and _ids_support(source_ids, field_name, evidence_by_id):
                    continue
                if any(eid in knowledge_ids or eid not in evidence_by_id for eid in raw_ids):
                    knowledge_only_citations.add(field_name)
                    healing_by_field[field_name] = _make_healing_gap(field_name, ticket)
        usage_candidates = _parse_usage_candidates(payload, raw_field_evidence)
        if knowledge_evidence:
            seen_usage = {c.usage for c in usage_candidates}
            for kb_candidate in knowledge_usage_candidates(knowledge_evidence):
                if kb_candidate.usage not in seen_usage:
                    usage_candidates.append(kb_candidate)
                    seen_usage.add(kb_candidate.usage)

        fact, field_evidence, validation_gaps, _ = validate_crypto_fact(
            raw_fact, raw_field_evidence, evidence_by_id, ticket=ticket,
            schema_profile=schema_profile)
        if fact.get("primitive") == "UNKNOWN":
            ids = field_evidence.get("primitive") or []
            backed = any(
                evidence_by_id.get(eid) is not None
                and not _is_knowledge_unit(evidence_by_id[eid])
                and evidence_by_id[eid].source_tool not in {"preview", "repo_map"}
                for eid in ids
            )
            if not backed:
                validation_gaps.append(EvidenceGap(
                    field="primitive", gap_type="unknown_unverified",
                    why="UNKNOWN primitive is not backed by a tool-retrieved evidence unit",
                    tool="inspect_code_window",
                    args={"file": _get(ticket, "file"), "line": int(_get(ticket, "line")), "radius": 25},
                ))
        if _test_vector_rule(ticket, schema_profile):
            fact["usage"] = "Test_Vector"
            usage_candidates = [UsageCandidate(
                "Test_Vector", ["ev_0"], 1.0, "l4_test_rule")]
            usage_resolution = UsageResolution(
                "Test_Vector", "test_rule", "l4_test_rule", ["ev_0"], 1.0,
                "L4/test code forces Test_Vector")
            usage_decision = None
            usage_audit = ({
                "mode": usage_resolver,
                "status": "resolved",
                "value": "Test_Vector",
                "rule": "l4_test_rule",
            } if usage_resolver == "evidence_v2" else {})
        else:
            if usage_resolver == "evidence_v2":
                usage_decision = resolve_usage_evidence(
                    ticket, fact, usage_candidates, evidence,
                    map_context=usage_map_context,
                    knowledge_evidence=knowledge_evidence,
                    recall_threshold=usage_recall_threshold,
                    enable_capability_probe=(schema_profile == "expansion-v1"),
                )
                usage_resolution = usage_decision.resolution
                usage_audit = usage_decision.to_audit()
            else:
                usage_resolution = resolve_usage(
                    ticket, fact, usage_candidates, evidence, map_context,
                    knowledge_evidence=knowledge_evidence,
                    test_vector_rule=False)
                usage_decision = None
                usage_audit = {}
            fact["usage"] = usage_resolution.value or "Unknown"
        gaps = []
        seen_gap_fields: set[str] = set()
        healing_gaps = list(healing_by_field.values())
        crypto_gaps = plan_required_gaps(
            fact, ticket, schema_profile=schema_profile)
        for gap in model_gaps + validation_gaps + healing_gaps + crypto_gaps:
            if gap.field not in CRYPTO_FIELDS:
                continue
            if gap.field in healing_by_field:
                healing = healing_by_field[gap.field]
                gap.tool = healing.tool
                gap.args = healing.args
                gap.why = healing.why
                gap.gap_type = healing.gap_type
                healed_gaps.add(gap.field)
            if gap.field in seen_gap_fields:
                continue
            if not _field_applicable(
                    gap.field, fact.get("primitive"),
                    schema_profile=schema_profile):
                continue
            if (gap.field == "curve"
                    and fact.get("primitive") in SELF_NAMED_CURVES
                    and fact.get("curve") == fact.get("primitive")
                    and field_evidence.get("curve")):
                continue
            if (not _field_required(
                        gap.field, fact.get("primitive"), ticket,
                        schema_profile=schema_profile)
                    and fact.get(gap.field) is None
                    and gap.gap_type != "knowledge_only_citation"):
                continue
            seen_gap_fields.add(gap.field)
            gaps.append(gap)

        if (usage_resolver == "evidence_v2"
                and not _test_vector_rule(ticket, schema_profile)
                and usage_decision is not None
                and usage_decision.status != "resolved"
                and max_usage_gaps > 0):
            usage_gap_count = 0
            for action in build_usage_followups(
                    ticket, evidence, usage_decision,
                    map_context=usage_map_context, max_gaps=max_usage_gaps):
                followup = EvidenceGap.from_dict(action)
                key = json.dumps({
                    "field": followup.field,
                    "tool": followup.tool,
                    "args": followup.args,
                }, sort_keys=True)
                if key in attempted:
                    continue
                gaps.append(followup)
                usage_gap_count += 1
                if usage_gap_count >= max_usage_gaps:
                    break

        if not any(fact.get(f) is not None for f in CRYPTO_FIELDS) and not gaps:
            return _result("abstain", "empty crypto fact and no gaps")

        if not gaps:
            if not _p0_route_outcome_guard_ok():
                return _result(
                    "abstain", "route outcome guard blocked acceptance")
            return _result("accepted", None)

        feedback = [f"{g.field}: {g.why}" for g in gaps][:4]

        new_units: list[Any] = []
        executed = 0
        for gap_index, gap in enumerate(gaps):
            if executed >= max_tasks_per_round:
                break
            _configure_gap(gap, ticket, gap_task_templates, from_file_required)
            route_hint = (find_experience_tool_route(experience_hints, gap.field)
                          if experience_hints else None)
            if (route_hint is not None and p0_route_policy
                    and (not _p0_route_budget_available()
                         or not _p0_hint_expected(route_hint, gap.field)
                         or gap.field not in ticket_missing_fields(ticket_dict))):
                route_hint = None
            route_filled = False
            route_meta: Optional[dict[str, Any]] = None
            if route_hint and (not gap.tool or gap.tool not in ALLOWED_TOOLS):
                filled = apply_experience_tool_routes(
                    [gap], [route_hint], ticket_dict, only_missing=True)
                if filled:
                    route_meta = filled[0]
                    route_filled = True
            if not gap.tool or gap.tool not in ALLOWED_TOOLS:
                continue

            observations: list[str] = []

            def _execute(candidate_gap: EvidenceGap) -> bool:
                key = json.dumps({"field": candidate_gap.field, "tool": candidate_gap.tool,
                                  "args": candidate_gap.args}, sort_keys=True)
                if key in attempted:
                    return False
                attempted.add(key)
                try:
                    observation = box.call(candidate_gap.tool, candidate_gap.args)
                except (BudgetExceeded, ToolError) as exc:
                    observation = f"ERROR: {exc}"
                observations.append(observation)
                if observation.startswith("ERROR:"):
                    return False
                if observation.strip() in _NO_RESULT:
                    return False
                if candidate_gap.tool == "lookup_knowledge":
                    added = False
                    for hit in _parse_knowledge_hits(observation):
                        if _attach_knowledge_hit(
                                hit, knowledge_evidence, known_kb_ids,
                                knowledge_base):
                            new_units.append(hit)
                            added = True
                    return added
                evidence_id = f"ev_{len(evidence)}"
                unit = _make_unit(evidence_id, candidate_gap, observation, ticket,
                                  candidate_gap.tool)
                if (usage_resolver == "evidence_v2"
                        and candidate_gap.tool == "inspect_code_window"):
                    try:
                        unit.focus_line = int(candidate_gap.args.get("line") or 0) or None
                    except (TypeError, ValueError):
                        unit.focus_line = None
                identity = (unit.source_tool, unit.file_path, unit.start_line, unit.summary)
                if identity in seen_units and candidate_gap.gap_type != "knowledge_only_citation":
                    return False
                seen_units.add(identity)
                new_units.append(unit)
                evidence.append(unit)
                return True

            def _record_route(meta: Optional[dict[str, Any]], phase: str) -> None:
                nonlocal p0_route_events
                if not meta:
                    return
                experience_audit["routes_applied"].append({
                    **meta,
                    "phase": phase,
                    "round": rounds,
                })
                if p0_route_policy:
                    p0_route_events += 1

            if multi_hypothesis:
                remaining_slots = max_tasks_per_round - executed
                remaining_gaps = len(gaps) - gap_index - 1
                per_gap_budget = max(1, remaining_slots - remaining_gaps)
                plan_budget = min(hypothesis_k, remaining_slots, per_gap_budget)
                plans = _hypothesis_plans_for_gap(
                    gap, ticket, evidence,
                    k=plan_budget,
                    prefix=f"r{rounds}_g{gap_index + 1}",
                    gap_task_templates=gap_task_templates,
                    from_file_required=from_file_required,
                    primitive=fact.get("primitive"),
                )
                records: list[dict[str, Any]] = []
                units_by_hypothesis: dict[str, EvidenceUnit] = {}
                used_tools: set[str] = set()
                route_recorded = False
                for plan in plans:
                    if executed >= max_tasks_per_round:
                        break
                    plan_gap = EvidenceGap(
                        field=gap.field, gap_type=gap.gap_type, why=gap.why,
                        tool=plan.tool, args=dict(plan.args),
                    )
                    before_new = len(new_units)
                    before_calls = len(box.calls)
                    executed += 1
                    progressed = _execute(plan_gap)
                    if (route_filled and not route_recorded
                            and len(box.calls) > before_calls
                            and plan.tool == gap.tool):
                        _record_route(route_meta, "fill_missing")
                        route_recorded = True
                    produced = new_units[before_new:] if len(new_units) > before_new else []
                    unit = produced[0] if produced and isinstance(produced[0], EvidenceUnit) else None
                    record = score_hypothesis(
                        plan,
                        unit=unit,
                        new_evidence=bool(unit is not None and progressed),
                        tool_already_used=plan.tool in used_tools,
                    )
                    record["executed"] = True
                    record["args"] = plan.args
                    record["expected_support"] = plan.expected_support
                    record["unit_evidence_id"] = unit.evidence_id if unit is not None else None
                    records.append(record)
                    if unit is not None:
                        units_by_hypothesis[plan.hypothesis_id] = unit
                        used_tools.add(plan.tool)

                front = pareto_front(records)
                selected_ids = {record["hypothesis_id"] for record in front}
                for record in records:
                    record["selected"] = record["hypothesis_id"] in selected_ids
                selected_evidence_ids = {
                    units_by_hypothesis[hid].evidence_id
                    for hid in selected_ids if hid in units_by_hypothesis
                }
                # Pareto selection decides which verified evidence units remain
                # visible to the next synthesis round.
                for record in records:
                    if record.get("selected"):
                        continue
                    unit = units_by_hypothesis.get(record["hypothesis_id"])
                    if unit is None or unit.evidence_id in selected_evidence_ids:
                        continue
                    new_units[:] = [u for u in new_units
                                    if getattr(u, "evidence_id", None) != unit.evidence_id]
                    evidence[:] = [u for u in evidence
                                   if getattr(u, "evidence_id", None) != unit.evidence_id]
                hypothesis_rounds.append({
                    "round": rounds,
                    "gap_field": gap.field,
                    "budget": plan_budget,
                    "plans": records,
                })
                continue

            inspect_required = (
                require_inspect_on_required_gap
                and gap.tool not in {"inspect_code_window", "trace_symbol_def"}
                and _field_required(
                    gap.field, fact.get("primitive"), ticket,
                    schema_profile=schema_profile))
            before_calls = len(box.calls)
            executed += 1
            progressed = _execute(gap)
            if route_filled and len(box.calls) > before_calls:
                _record_route(route_meta, "fill_missing")

            # A learned route supplements a valid model-selected tool instead
            # of replacing it. Attempt it once when a per-round slot remains.
            fallback_allowed = True
            if p0_route_policy:
                fallback_allowed = bool(
                    route_hint
                    and _p0_route_budget_available()
                    and not progressed
                    and gap.field in ticket_missing_fields(ticket_dict)
                    and _p0_hint_expected(route_hint, gap.field)
                    and tool_route_has_trigger_key(route_hint, "primitive_hint")
                )
            if (route_hint and not route_filled
                    and executed < max_tasks_per_round and fallback_allowed):
                route_gap = EvidenceGap(
                    field=gap.field, gap_type=gap.gap_type, why=gap.why,
                    tool=None, args={},
                )
                applied = apply_experience_tool_routes(
                    [route_gap], [route_hint], ticket_dict, only_missing=True)
                duplicate_route = (
                    p0_route_policy and applied
                    and route_gap.tool == gap.tool
                    and route_gap.args == gap.args
                )
                if applied and route_gap.tool in ALLOWED_TOOLS and not duplicate_route:
                    before_calls = len(box.calls)
                    executed += 1
                    route_progress = _execute(route_gap)
                    if len(box.calls) > before_calls:
                        _record_route(applied[0], "fallback")
                    progressed = progressed or route_progress

            # At least one inspect/trace for required gaps, without replacing
            # the model's original tool.
            if inspect_required and executed < max_tasks_per_round:
                inspect_gap = EvidenceGap(
                    field=gap.field, gap_type=gap.gap_type, why=gap.why,
                    tool="inspect_code_window",
                    args=_default_task_args("inspect_code_window", gap, ticket))
                executed += 1
                inspect_progress = _execute(inspect_gap)
                progressed = progressed or inspect_progress

            # If the primary task found nothing, try one alternate tool.
            if not progressed and retry_alternate_tool and executed < max_tasks_per_round:
                alternate = _alternate_tool(gap.tool or "")
                if alternate:
                    alt_gap = EvidenceGap(
                        field=gap.field, gap_type=gap.gap_type, why=gap.why,
                        tool=alternate, args=_default_task_args(alternate, gap, ticket))
                    if from_file_required and alternate == "inspect_code_window":
                        alt_gap.args.setdefault("file", _get(ticket, "file"))
                    if alternate == "trace_symbol_def":
                        alt_gap.args.setdefault("from_file", _get(ticket, "file"))
                    executed += 1
                    progressed = _execute(alt_gap) or progressed

            # Trace ALL_CAPS constants seen in the evidence, e.g.
            # DH_PRIVATE_KEY_MINIMUM_BIT_LENGTH or AES_CTR_BYTE_LENGTH.
            if trace_constants and gap.field in {"key_size", "curve"}:
                queue = _constant_symbols(
                    "\n".join(observations), field=gap.field,
                    primitive=str(fact.get("primitive") or ""))
                if (trace_modulus and gap.field == "key_size"
                        and fact.get("primitive") in {"RSA", "DSA", "DH"}
                        and "MODULUS" not in queue):
                    queue.insert(0, "MODULUS")
                seen_symbols: set[str] = set()
                while queue and executed < max_tasks_per_round:
                    symbol = queue.pop(0)
                    if symbol in seen_symbols:
                        continue
                    seen_symbols.add(symbol)
                    trace_gap = EvidenceGap(
                        field=gap.field, gap_type=gap.gap_type, why=gap.why,
                        tool="trace_symbol_def",
                        args={"symbol": symbol, "from_file": _get(ticket, "file")})
                    before = len(observations)
                    executed += 1
                    _execute(trace_gap)
                    if trace_recursive_constants and executed < max_tasks_per_round:
                        for extra in _constant_symbols(
                                "\n".join(observations[before:]), field=gap.field,
                                primitive=str(fact.get("primitive") or "")):
                            if extra not in seen_symbols and extra not in queue:
                                queue.append(extra)

        if not new_units:
            if (usage_resolver == "evidence_v2"
                    and not any(g.field in CRYPTO_FIELDS for g in gaps)
                    and any(fact.get(f) is not None for f in CRYPTO_FIELDS)):
                if not _p0_route_outcome_guard_ok():
                    return _result(
                        "abstain", "route outcome guard blocked acceptance")
                return _result("accepted", "usage evidence could not be extended")
            return _result("abstain", "no new evidence could be collected")

        # Tool execution can add the decisive usage evidence in the last
        # allowed round. Re-run the deterministic usage gate immediately so a
        # fresh evidence unit is not ignored until a model re-synthesis that may
        # never happen.
        if (new_units
                and usage_resolver == "evidence_v2"
                and not _test_vector_rule(ticket, schema_profile)):
            usage_decision = resolve_usage_evidence(
                ticket, fact, usage_candidates, evidence,
                map_context=usage_map_context,
                knowledge_evidence=knowledge_evidence,
                recall_threshold=usage_recall_threshold,
                enable_capability_probe=(schema_profile == "expansion-v1"),
            )
            usage_resolution = usage_decision.resolution
            usage_audit = usage_decision.to_audit()
            fact["usage"] = usage_resolution.value or "Unknown"
            crypto_complete = (
                fact.get("primitive") not in {None, "UNKNOWN"}
                and not plan_required_gaps(
                    fact, ticket, schema_profile=schema_profile)
            )
            if (crypto_complete and p0_route_policy
                    and not _p0_route_outcome_guard_ok()):
                crypto_complete = False
            if usage_decision.status == "resolved" and crypto_complete:
                gaps.clear()
                return _result("accepted", None)

    if (usage_resolver == "evidence_v2"
            and not plan_required_gaps(
                fact, ticket, schema_profile=schema_profile)
            and any(fact.get(f) is not None for f in CRYPTO_FIELDS)):
        if not _p0_route_outcome_guard_ok():
            return _result("abstain", "route outcome guard blocked acceptance")
        return _result("accepted", "round budget exhausted with unresolved usage")
    return _result("abstain", "round budget exhausted")


def build_messages(
    ticket: Any,
    map_context: dict[str, Any],
    evidence: list[Any],
    *,
    feedback: Optional[list[str]] = None,
    seed: Optional[dict[str, Any]] = None,
    knowledge_enabled: bool = False,
    knowledge_hints: Optional[list[Any]] = None,
    experience_hints: Optional[Iterable[dict[str, Any]]] = None,
    schema_profile: str = "legacy",
) -> list[dict[str, str]]:
    ticket_view = {
        "ticket_id": _get(ticket, "ticket_id"),
        "repo_id": _get(ticket, "repo_id"),
        "file": _get(ticket, "file"),
        "line": _get(ticket, "line"),
        "language": _get(ticket, "language"),
        "difficulty": _get(ticket, "difficulty"),
        "l4_subtype": _get(ticket, "l4_subtype"),
        "candidate": _get(ticket, "candidate"),
    }
    user = (
        "Ticket:\n" + json.dumps(ticket_view, ensure_ascii=False, indent=2)
        + "\n\nRepository map:\n" + json.dumps(map_context, ensure_ascii=False, indent=2)
        + "\n\nLocator seed (not evidence; verify it):\n" + json.dumps(seed or {}, ensure_ascii=False, indent=2)
        + "\n\nSource evidence:\n" + json.dumps([e.to_prompt_dict() for e in evidence], ensure_ascii=False, indent=2)
    )
    hints = list(knowledge_hints or [])
    # Keep the prompt byte-identical to the no-KB prompt when no knowledge
    # hint matched; otherwise KB-enabled runs with empty hints are confounded
    # with a prompt-template change.
    has_knowledge_hints = bool(hints)
    if has_knowledge_hints:
        user += (
            "\n\nKnowledge hints (semantic hints only, NOT source evidence; "
            "never cite these ids in field_evidence for crypto fact fields):\n"
            + json.dumps([h.to_prompt_dict() for h in hints], ensure_ascii=False, indent=2)
        )
    if feedback:
        user += "\n\nPrevious validation feedback (fix these or emit a gap):\n- " + "\n- ".join(feedback)
    user += "\n\nSynthesize the fact or list the missing evidence gaps."
    rendered_experience = render_experience_hints(
        experience_hints or [],
        ticket={"candidate": _get(ticket, "candidate") or {}},
    )
    system_parts = [system_prompt_for_profile(schema_profile)]
    if rendered_experience:
        system_parts.append(
            EXPERIENCE_HINT_RULES
            + json.dumps(rendered_experience, ensure_ascii=False, indent=2)
        )
    if has_knowledge_hints:
        system_parts.append(KNOWLEDGE_RULES)
    system = "\n\n".join(system_parts)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def summarize_tool_output(
    gap: EvidenceGap,
    observation: str,
    ticket: Any,
    constructor_model: Any = None,
) -> EvidenceUnit:
    """Optional 7B constructor hook; deterministic fallback is in _make_unit."""
    if constructor_model is None:
        return _make_unit("ev_tmp", gap, observation, ticket, gap.tool or "tool")
    prompt = (
        "Summarize this tool output into one evidence unit. Return JSON with "
        "summary, supports (fields it supports), confidence.\n"
        f"Gap: {json.dumps(gap.to_dict(), ensure_ascii=False)}\n"
        f"Tool output:\n{observation[:4000]}"
    )
    raw = constructor_model.generate([{"role": "user", "content": prompt}])
    payload = _extract_json(raw) or {}
    unit = _make_unit("ev_tmp", gap, observation, ticket, gap.tool or "tool")
    if payload.get("summary"):
        unit.summary = str(payload["summary"])[:240]
    if isinstance(payload.get("supports"), list):
        unit.supports = [str(x) for x in payload["supports"] if x] or unit.supports
    if isinstance(payload.get("confidence"), (int, float)):
        unit.confidence = float(payload["confidence"])
    return unit
