"""Deterministic usage resolution for S0 v7.

The synthesis model proposes `usage_candidates`; this module resolves them with
semantic cues and evidence. It never calls a model and never uses repo/file
whitelists.

Priority (highest first):
  test_rule > jwt_token (policy) > jwt_token (KB) > kem_dh > tls_ssh
  > rfc6979 > auth_signature > at_rest > checksum > password
  > knowledge_candidate > candidate_vote > unknown
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

USAGE_VALUES = {
    "Authentication_Signature", "Key_Exchange", "Data_At_Rest_Encryption",
    "Data_In_Transit_Encryption", "Password_Hashing", "Token_Signing",
    "Non_Security_Checksum", "Cache_Key", "Test_Vector", "Capability_Probe",
    "Documentation", "Unknown",
}
USAGE_LOOKUP = {v.lower(): v for v in USAGE_VALUES}

SIGNATURE_PRIMITIVES = {"RSA", "ECDSA", "Ed25519", "Ed448", "DSA", "ML-DSA", "SLH-DSA"}
KEM_PRIMITIVES = {"ML-KEM"}
DH_PRIMITIVES = {"ECDH", "DH", "X25519", "X448"}
HASH_PRIMITIVES = {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA-3"}
SYMMETRIC_PRIMITIVES = {"AES", "ChaCha20", "3DES", "DES", "RC4", "HMAC"}
# Expansion-schema primitives are disjoint from the legacy enum, so these
# additions cannot change historical A0/usage-v3 behavior.
PASSWORD_HASH_PRIMITIVES = {"PBKDF2", "scrypt", "bcrypt", "Argon2"}


def normalize_usage(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return USAGE_LOOKUP.get(text.lower())


@dataclass
class UsageCandidate:
    usage: str
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0
    cue: str = ""
    legacy: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"usage": self.usage, "evidence_ids": list(self.evidence_ids),
                "confidence": self.confidence, "cue": self.cue,
                "legacy": self.legacy}


@dataclass
class UsageResolution:
    value: Optional[str]
    method: str
    rule: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0
    reason: str = ""
    cue: str = ""
    manual_review: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"value": self.value, "method": self.method, "rule": self.rule,
                "evidence_ids": list(self.evidence_ids),
                "confidence": self.confidence, "reason": self.reason,
                "cue": self.cue, "manual_review": self.manual_review}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _candidate(item: Any) -> Optional[UsageCandidate]:
    if isinstance(item, UsageCandidate):
        return item
    if isinstance(item, str):
        usage = normalize_usage(item)
        return UsageCandidate(usage) if usage else None
    if isinstance(item, dict):
        usage = normalize_usage(item.get("usage"))
        if usage is None:
            return None
        ids = item.get("evidence_ids") or item.get("evidence") or []
        if isinstance(ids, str):
            ids = [ids]
        try:
            confidence = max(0.0, min(1.0, float(item.get("confidence") or 0.0)))
        except (TypeError, ValueError):
            confidence = 0.0
        return UsageCandidate(
            usage, [str(x) for x in ids if x], confidence,
            str(item.get("cue") or ""), bool(item.get("legacy", False)))
    return None


def _candidate_list(candidates: Iterable[Any]) -> list[UsageCandidate]:
    out, seen = [], set()
    for item in candidates or []:
        c = _candidate(item)
        if c is None or c.usage in seen:
            continue
        seen.add(c.usage)
        out.append(c)
    return out


def _is_l4(ticket: Any) -> bool:
    difficulty = str(_get(ticket, "difficulty") or "")
    subtype = str(_get(ticket, "l4_subtype") or "")
    path = str(_get(ticket, "file") or "").lower()
    if difficulty.endswith("L4_Hard_Negative") or subtype.endswith("TEST_CODE"):
        return True
    return bool(re.search(r"(^|/)(tests?|spec)/|(^|/)test_|_test\.|test_", path))


def _text(ticket: Any, evidence: Iterable[Any], map_context: dict[str, Any] | None) -> str:
    parts = [
        str(_get(ticket, "file") or ""),
        str(_get(ticket, "difficulty") or ""),
        str(_get(ticket, "l4_subtype") or ""),
        str(_get(ticket, "candidate", {}) or ""),
    ]
    if isinstance(map_context, dict):
        for key in ("imports", "callers", "classes", "enclosing_scope", "config_keys"):
            value = map_context.get(key)
            if value:
                parts.append(str(value))
    for unit in evidence or []:
        if str(_get(unit, "kind", "") or "") == "knowledge":
            continue
        parts.append(str(_get(unit, "summary", "")))
        parts.append(str(_get(unit, "file_path", "")))
        parts.append(str(_get(unit, "raw_code", ""))[:600])
    return "\n".join(parts).lower().replace("_", " ")


def _local_text(ticket: Any) -> str:
    parts = [
        str(_get(ticket, "file") or ""),
        str(_get(ticket, "candidate", {}) or ""),
        str(_get(ticket, "difficulty") or ""),
        str(_get(ticket, "l4_subtype") or ""),
    ]
    return "\n".join(parts).lower().replace("_", " ")


def _candidate_evidence(candidates: list[UsageCandidate], usage: str) -> list[str]:
    for c in candidates:
        if c.usage == usage:
            return list(c.evidence_ids)
    return []


def _result(value: str, method: str, rule: str, candidates: list[UsageCandidate],
            confidence: float, reason: str, cue: str = "") -> UsageResolution:
    return UsageResolution(
        value=value, method=method, rule=rule,
        evidence_ids=_candidate_evidence(candidates, value),
        confidence=confidence, reason=reason, cue=cue)


def _evidence_units(evidence: Iterable[Any]) -> dict[str, Any]:
    return {str(_get(u, "evidence_id", "")): u for u in evidence or []}


def _tool_evidence_count(ids: list[str], by_id: dict[str, Any]) -> int:
    count = 0
    for eid in ids:
        unit = by_id.get(eid)
        if unit is None:
            continue
        tool = str(_get(unit, "source_tool", ""))
        if tool and tool not in {"preview", "repo_map"}:
            count += 1
    return count


def _vote(candidates: list[UsageCandidate], text: str, evidence: Iterable[Any]) -> UsageResolution:
    by_id = _evidence_units(evidence)
    scored = []
    for c in candidates:
        cue_hit = 1.0 if c.cue and c.cue.lower() in text else 0.0
        tool_count = _tool_evidence_count(c.evidence_ids, by_id)
        score = 0.6 * cue_hit + 0.4 * min(tool_count, 2) / 2
        scored.append((score, c))
    if not scored:
        return UsageResolution(None, "unknown", "no_candidates", [], 0.0,
                               "no usage candidates", "", manual_review=True)
    scored.sort(key=lambda item: item[0], reverse=True)
    top_score, top = scored[0]
    second = scored[1][0] if len(scored) > 1 else 0.0
    if top_score < 0.5 or (top_score - second) < 0.15:
        return UsageResolution(None, "unknown", "candidate_margin",
                               [], top_score,
                               "no candidate has a sufficient cue/evidence margin",
                               top.cue, manual_review=True)
    return UsageResolution(top.usage, "candidate_vote", "candidate_vote",
                           list(top.evidence_ids), top_score,
                           "top candidate has cue/evidence support", top.cue)


def knowledge_usage_candidates(knowledge_evidence: Iterable[Any] | None) -> list[UsageCandidate]:
    """Turn verified knowledge usage assertions into UsageCandidate objects."""
    out: list[UsageCandidate] = []
    seen: set[str] = set()
    for item in knowledge_evidence or []:
        if isinstance(item, dict):
            supports = item.get("supports")
            assertions = item.get("assertions") or {}
            if supports is None:
                supports = assertions.get("supports") or []
            eid = str(item.get("evidence_id") or "")
            kb_id = str(item.get("kb_id") or "")
            try:
                confidence = float(item.get("confidence") or 0.0)
            except (TypeError, ValueError):
                confidence = 0.0
        else:
            supports = list(getattr(item, "supports", []) or [])
            assertions = getattr(item, "assertions", {}) or {}
            eid = str(getattr(item, "evidence_id", "") or "")
            kb_id = str(getattr(item, "kb_id", "") or "")
            try:
                confidence = float(getattr(item, "confidence", 0.0) or 0.0)
            except (TypeError, ValueError):
                confidence = 0.0
        if "usage" not in set(supports):
            continue
        for raw in assertions.get("usage_candidates") or []:
            usage = normalize_usage(raw)
            if usage is None or usage in seen:
                continue
            seen.add(usage)
            out.append(UsageCandidate(
                usage, [eid] if eid else [], confidence, f"kb:{kb_id}"))
    return out


def _explicit_token_context(ticket: Any, text: str) -> Optional[str]:
    """Return an explicit JWS/JWT/EdDSA-alg cue, not a bare 'eddsa' mention.

    ``jose`` alone is excluded because repository/package paths such as
    ``pqblocks_jose`` contain it; the existing HMAC/JOSE policy still handles
    that case, and KB Token_Signing requires a specific jwt/jws or alg cue.
    """
    local = _local_text(ticket)
    match = re.search(r"\b(jwt|jws|jsonwebtoken|pyjwt|jjwt)\b", local)
    if match:
        return match.group(0)
    match = re.search(
        r"\b(?:alg|algorithm)\s*[=:]\s*[\"']?eddsa[\"']?\b", text)
    if match:
        return match.group(0)
    return None


def resolve_usage(
    ticket: Any,
    fact: dict[str, Any] | Any,
    candidates: Iterable[Any],
    evidence: Iterable[Any],
    map_context: dict[str, Any] | None = None,
    knowledge_evidence: Iterable[Any] | None = None,
    *,
    test_vector_rule: bool | None = None,
) -> UsageResolution:
    """Resolve usage from semantic cues, evidence and candidates."""
    primitive = str(_get(fact, "primitive") or "")
    cands = _candidate_list(candidates)
    kb_cands = knowledge_usage_candidates(knowledge_evidence)
    text = _text(ticket, evidence, map_context)
    token_context = _explicit_token_context(ticket, text)
    signature_like = primitive == "HMAC" or primitive in SIGNATURE_PRIMITIVES
    # R5: a KB Token_Signing hint is only allowed with an explicit JWS/JWT
    # context on a signing/MAC primitive; bare "eddsa"/"ed25519" is not enough.
    kb_cands = [
        c for c in kb_cands
        if c.usage != "Token_Signing" or (token_context and signature_like)
    ]

    # 1. Test code / L4 / test vectors.
    if test_vector_rule is None:
        test_vector_rule = _is_l4(ticket)
    if test_vector_rule:
        return _result("Test_Vector", "test_rule", "l4_or_test_path",
                       cands, 1.0, "L4/test code or test path forces Test_Vector")

    # 2. JWT/JWS token signing.
    local = _local_text(ticket)
    jwt_cue = re.search(r"\b(jwt|jws|jsonwebtoken|pyjwt|jjwt|jose)\b", local)
    token_cue = re.search(r"\b(jwt|jws|jsonwebtoken|pyjwt|jjwt)\b", local)
    if jwt_cue and (primitive == "HMAC" or (primitive in SIGNATURE_PRIMITIVES and token_cue)):
        return _result("Token_Signing", "policy", "jwt_token_signing", cands,
                       0.9, "JWT/JWS context maps to Token_Signing", jwt_cue.group(0))

    # 2b. Knowledge-backed token signing (only with explicit JWS/JWT context,
    # e.g. EdDSA + alg=EdDSA/JWS — not a generic Ed25519 mention).
    kb_token = next((c for c in kb_cands if c.usage == "Token_Signing"), None)
    if kb_token is not None and token_context:
        return _result("Token_Signing", "knowledge", "kb_token_signing", kb_cands,
                       kb_token.confidence or 0.85,
                       "knowledge base maps an explicit JWS/JWT/EdDSA-alg context to Token_Signing",
                       token_context)

    # 3. KEM / DH key exchange.
    if primitive in KEM_PRIMITIVES or primitive in DH_PRIMITIVES:
        return _result("Key_Exchange", "policy", "kem_or_dh", cands,
                       0.9, f"{primitive} is a key-establishment primitive")

    # 4a. OTR hash is part of authentication, not bulk transport.
    if "otr" in text and primitive in HASH_PRIMITIVES:
        return _result("Authentication_Signature", "policy", "otr_hash_auth",
                       cands, 0.75, "OTR hash supports authentication",
                       "otr")

    # 4. TLS/SSH transport (not for signature primitives).
    tls_cue = re.search(r"\b(tls|ssl|ssh|handshake|paramiko|asyncssh|record layer|transport|otr4j)\b|\bjwe\b", text)
    if tls_cue and primitive not in SIGNATURE_PRIMITIVES:
        return _result("Data_In_Transit_Encryption", "policy", "tls_ssh_transport",
                       cands, 0.85, "TLS/SSH transport context", tls_cue.group(0))

    # 5. Authentication signature.
    if "rfc6979" in text:
        return _result("Authentication_Signature", "policy", "rfc6979_aux_hmac",
                       cands, 0.8, "RFC6979 auxiliary HMAC supports signature generation",
                       "rfc6979")
    auth_cue = re.search(r"\b(sign|verify|auth|fido2?|webauthn|ctap|credential|certificate|cert|x509|attest|passkey)\b", text)
    if primitive in SIGNATURE_PRIMITIVES and auth_cue:
        return _result("Authentication_Signature", "policy", "signature_auth",
                       cands, 0.8, "signature primitive in authentication context",
                       auth_cue.group(0))

    # 5a. JavaCard applet hash is typically an authentication primitive.
    applet_cue = re.search(r"(applet|cryptoops|javacard)", text)
    if primitive in HASH_PRIMITIVES and applet_cue:
        return _result("Authentication_Signature", "policy", "applet_hash_auth",
                       cands, 0.7, "JavaCard applet hash in authentication context",
                       applet_cue.group(0))

    # 5b. ML-DSA/SLH-DSA are authentication signatures by default.
    if primitive in {"ML-DSA", "SLH-DSA"}:
        return _result("Authentication_Signature", "policy", "pq_signature_default",
                       cands, 0.55, f"{primitive} is a signature primitive")

    # 5c. Expansion password-hashing/KDF families are explicit from the
    # primitive itself plus a password/KDF cue. Keep this before the legacy
    # at-rest branch so a password hasher cannot be mistaken for an encryptor.
    password_cue = re.search(
        r"\b(password|passwd|pbkdf2|bcrypt|argon2|scrypt)\b", text)
    expansion_password_cue = re.search(
        r"\b(password|passwd|pbkdf2|bcrypt|argon2|scrypt|kdf)\b", text)
    if primitive in PASSWORD_HASH_PRIMITIVES and expansion_password_cue:
        return _result("Password_Hashing", "policy", "password_hashing",
                       cands, 0.85, "explicit password-hashing family/API context",
                       expansion_password_cue.group(0))

    # 6. Encryption at rest. HKDF is included only for cases where the
    # derived key is visibly used in storage/encryption context.
    rest_cue = re.search(r"\b(keystore|keychain|storage|database|at[- ]rest|disk|backup|persist)\b|aesgcm", text)
    if (primitive in SYMMETRIC_PRIMITIVES or primitive == "HKDF") and rest_cue:
        return _result("Data_At_Rest_Encryption", "policy", "at_rest",
                       cands, 0.75, "cipher in storage/at-rest context", rest_cue.group(0))

    # 7. Non-security checksum.
    checksum_cue = re.search(r"\b(checksum|integrity|digest|fingerprint)\b", text)
    if primitive in HASH_PRIMITIVES and checksum_cue:
        return _result("Non_Security_Checksum", "policy", "checksum",
                       cands, 0.7, "hash used as a checksum/integrity marker", checksum_cue.group(0))

    # 8. Password hashing.
    if password_cue and primitive != "HKDF":
        return _result("Password_Hashing", "policy", "password_hashing",
                       cands, 0.85, "password/KDF context", password_cue.group(0))

    # 8b. Knowledge fallback after deterministic policies.
    if kb_cands:
        top = max(kb_cands, key=lambda c: c.confidence)
        if top.confidence >= 0.5:
            return _result(top.usage, "knowledge", "kb_usage", kb_cands,
                           top.confidence,
                           "knowledge base supplies a usage candidate", top.cue)

    # 9. Candidate vote.
    return _vote(cands, text, evidence)
