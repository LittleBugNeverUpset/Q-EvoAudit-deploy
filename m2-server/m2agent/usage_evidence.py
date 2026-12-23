"""Evidence-constrained usage attribution for S0.

The resolver separates two gates:

1. Recall gate: a low threshold admits plausible usage candidates into
   verification (or targeted evidence acquisition). It never resolves usage.
2. Decision gate: ``resolved`` requires exactly one usage supported by direct
   source evidence and no competing direct-evidence hypothesis.

Knowledge entries and repository-level hints may widen recall, but they are
never treated as direct source-code evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .usage_policy import (
    DH_PRIMITIVES,
    HASH_PRIMITIVES,
    KEM_PRIMITIVES,
    PASSWORD_HASH_PRIMITIVES,
    SIGNATURE_PRIMITIVES,
    SYMMETRIC_PRIMITIVES,
    UsageCandidate,
    UsageResolution,
    knowledge_usage_candidates,
    normalize_usage,
)


DEFAULT_RECALL_THRESHOLD = 0.10
USAGE_STATUSES = {"resolved", "ambiguous", "insufficient"}
USAGE_EVIDENCE_RULES_VERSION = "w5-usage-evidence-v3"


@dataclass
class UsageEvidenceDecision:
    """Result of the two-gate usage resolver.

    ``resolution`` keeps compatibility with the existing S0 result contract.
    The remaining fields form the audit record used by diagnostics and replay.
    """

    resolution: UsageResolution
    status: str
    value: Optional[str]
    recall_threshold: float
    candidates: list[dict[str, Any]] = field(default_factory=list)
    direct_support: dict[str, list[str]] = field(default_factory=dict)
    contextual_support: dict[str, list[str]] = field(default_factory=dict)
    weak_support: dict[str, list[str]] = field(default_factory=dict)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    invalid_evidence_ids: list[str] = field(default_factory=list)
    skipped_candidates: list[dict[str, Any]] = field(default_factory=list)

    def to_audit(self) -> dict[str, Any]:
        return {
            "mode": "evidence_v2",
            "rules_version": USAGE_EVIDENCE_RULES_VERSION,
            "status": self.status,
            "value": self.value,
            "recall_threshold": self.recall_threshold,
            "candidates": list(self.candidates),
            "direct_support": {k: list(v) for k, v in self.direct_support.items()},
            "contextual_support": {k: list(v) for k, v in self.contextual_support.items()},
            "weak_support": {k: list(v) for k, v in self.weak_support.items()},
            "conflicts": list(self.conflicts),
            "invalid_evidence_ids": list(self.invalid_evidence_ids),
            "skipped_candidates": list(self.skipped_candidates),
        }


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _unit_text(unit: Any, *, direct: bool = False, ticket: Any = None) -> str:
    if not direct:
        parts = [
            str(_get(unit, "summary", "") or ""),
            str(_get(unit, "raw_code", "") or ""),
        ]
        return "\n".join(parts)
    raw = str(_get(unit, "raw_code", "") or "")
    source_tool = str(_get(unit, "source_tool", "") or "")
    unit_file = str(_get(unit, "file_path", "") or "")
    ticket_file = str(_get(ticket, "file", "") or "") if ticket is not None else ""
    try:
        ticket_line = int(_get(ticket, "line", 0) or 0) if ticket is not None else 0
    except (TypeError, ValueError):
        ticket_line = 0
    focus_line = 0
    if source_tool == "preview" and ticket_line and ticket_file == unit_file:
        focus_line = ticket_line
    elif source_tool == "inspect_code_window":
        try:
            focus_line = int(_get(unit, "focus_line", 0) or 0)
        except (TypeError, ValueError):
            focus_line = 0
    if focus_line:
        focused: list[str] = []
        for line in raw.splitlines():
            match = re.match(r"^\s*(\d+)\s*\|\s?(.*)$", line)
            if match and abs(int(match.group(1)) - focus_line) <= 6:
                focused.append(match.group(2))
        if focused:
            raw = "\n".join(focused)
    cleaned: list[str] = []
    for line in raw.splitlines():
        if " | " in line:
            line = line.split(" | ", 1)[1]
        body = line.strip()
        if body.startswith(("//", "#", "/*", "*")):
            continue
        body = re.sub(r"\s+//.*$", "", body)
        body = re.sub(r"\s+#.*$", "", body)
        cleaned.append(body)
    return "\n".join(cleaned).lower()


def _matches(patterns: Iterable[str], text: str) -> bool:
    return any(re.search(pattern, text, re.I) for pattern in patterns)


_TOKEN_SIGNING_PATTERNS = (
    r"\b(?:jwt|jws|jsonwebtoken|pyjwt|jjwt)\s*\.\s*(?:encode|decode|sign|verify|create|serialize)\s*\(",
    r"\bjwt\s*\.\s*create\s*\(",
    r"\bsignedjwt\s*\(",
    r"\b(?:signjwt|createjwt)\s*\(",
    r"\bjwts\s*\.\s*(?:builder|parser)\s*\(",
    r"\b(?:jwtbuilder|defaultjwtbuilder|jwtparser|defaultjwtparser)\b",
    r"\bresolve(?:r|rs|ing)?signingkey\s*\(",
    r"\bsigningkeyresolver(?:adapter)?\b",
    r"\bhmacsha(?:256|384|512)?keyfor\s*\(",
    r"\bjwts\s*\.\s*sig\b",
    r"\bsignwith\s*\([^;\n]{0,160}\b(?:jwtbuilder|jwts|signaturealgorithm|securedigestalgorithm)\b",
    r"\bverifywith\s*\([^;\n]{0,160}\b(?:jwtbuilder|jwts|signaturealgorithm|securedigestalgorithm)\b",
)

_JWT_LIBRARY_CONTEXT_RE = re.compile(
    r"(?:io\.jsonwebtoken\.|com\.nimbusds\.(?:jwt|jws|jose)\.|"
    r"org\.jose4j\.(?:jwt|jws)\.|jwt\.algorithms|"
    r"\bjose\.(?:backends|constants|exceptions|jws|jwt|utils)\b)",
    re.I,
)

_JWT_OPERATION_PATTERNS = (
    r"\bhmac\b",
    r"\bsecretkeyspec\b",
    r"\bmac\s*\.\s*getinstance\b",
    r"\bsignature\s*\.\s*getinstance\b",
    r"\bsignwith\s*\(",
    r"\bverifywith\s*\(",
    r"\brfc\s*7518\b",
    r"\bjwts\b",
    r"\bjwtbuilder\b",
)

_SIGNATURE_PATTERNS = (
    r"\bsignature\s*\.\s*getinstance\s*\(",
    r"\.\s*initsign\s*\(",
    r"\.\s*initverify\s*\(",
    r"\b(?:signer|signature)\s*\.\s*(?:sign|verify)\s*\(",
    r"(?:mldsa|mldsa65|mldsa87|ml_dsa|ed25519|ed448|ecdsa|dsa|rsa)\w*(?:[^;\n]{0,160})\.\s*(?:sign|verify)\s*\(",
    r"\b(?:mldsa\w*|ml_dsa\w*)_(?:sign|verify)\b",
    r"\beddsa[_-]?25519\w*_(?:sign|verify)\b",
    r"\b(?:private_key|privkey|privatekey)\s*\.\s*sign\s*\(",
    r"\b(?:public_key|pubkey|publickey)\s*\.\s*verify\s*\(",
    r"\b(?:ecdsa_sign|dsa_sign|ed25519_sign|fido_sign)\b",
)

_SINGLE_PURPOSE_SIGNATURE_PATTERNS: dict[str, tuple[str, ...]] = {
    "DSA": (
        r"\bdsa(?:private|public)key\b",
        r"(?:keypairgenerator|keyfactory|signature)\s*\.\s*getinstance\s*\([^)]*[\"'][^\"']*dsa[^\"']*[\"']",
        r"\bdsa[_-]?(?:keygen|generate|sign|verify)\b",
    ),
    "Ed25519": (
        r"\bed25519(?:private|public)?key\b",
        r"\beddsa[_-]?25519\b",
    ),
    "Ed448": (
        r"\bed448(?:private|public)?key\b",
        r"\beddsa[_-]?448\b",
    ),
    "ML-DSA": (
        r"\b(?:mldsa|ml_dsa)\w*\b",
    ),
    "SLH-DSA": (
        r"\b(?:slhdsa|slh_dsa)\w*\b",
    ),
}

_KEY_EXCHANGE_PATTERNS = (
    r"\bkeyagreement\s*\.\s*getinstance\s*\(",
    r"\.\s*dophase\s*\(",
    r"\.\s*generatesecret\s*\(",
    r"\bcompute(?:sharedsecret|_shared_secret)\b",
    r"(?:x25519|x448)\w*(?:[^;\n]{0,160})\.\s*(?:generate|keygen|exchange|shared_secret)\s*\(",
    r"(?:x25519|x448)\w*_(?:keygen|generate|exchange|shared_secret)\b",
)

_KEM_PATTERNS = (
    r"\.\s*(?:encapsulate|decapsulate)\s*\(",
    r"\b(?:ml_?kem|mlkem|kyber)\w*(?:_|\.)\s*(?:encaps|encapsulate|decaps|decapsulate|keygen|keypair)\b",
)

_PASSWORD_PATTERNS = (
    r"\bpbkdf2\w*\s*\.\s*(?:derive|hash|generate|getkey)\w*\s*\(",
    r"\bpbkdf2_hmac\s*\(",
    r"\bbcrypt\s*\.\s*(?:hashpw|gensalt|hash|checkpw)\s*\(",
    r"\bargon2\w*\s*\.\s*(?:hash|verify|passwordhasher)\b",
    r"\bscrypt\s*\(",
    r"\bpasswordencoder\s*\.\s*(?:encode|matches)\s*\(",
    r"\bnew\s+bcryptpasswordencoder\s*\(",
    r"\.\s*hashpw\s*\(",
    r"\bhash_password\b",
)

# Expansion-schema password/KDF APIs are kept separate from the legacy
# patterns so the frozen usage-v3 behavior on legacy primitives stays exact.
_EXPANSION_PASSWORD_PATTERNS = (
    r"\b(?:pbkdf2|argon2)\w*(?:\s*\.\s*\w+)*\s*\.\s*"
    r"(?:derive(?:_key)?|hash(?:_secret|_password)?|generate(?:bytes|key)?|getkey|"
    r"verify|passwordhasher|encrypt|matches)\w*\s*\(",
    r"\b(?:hashlib\s*\.\s*)?(?:pbkdf2_hmac|scrypt)\s*\(",
    r"\bbcrypt\s*\.\s*(?:hashpw|gensalt|checkpw|hash)\w*\s*\(",
    r"\.\s*hashpw\s*\(",
    r"\b(?:openbsdbcrypt|bcrypthash)\s*\.\s*generate\s*\(",
    r"\b(?:matchespassword|passwordsmatch)\s*\(",
    r"\bnew\s+(?:argon2bytesgenerator|bcryptpasswordencoder|"
    r"pbkdf2passwordencoder)\b",
    r"\b(?:hashpassword|encryptpassword|check_password|"
    r"make_password)\s*\(",
)

_HKDF_DERIVATION_PATTERNS = (
    r"\b(?:hkdf|hmackeyderivationfunction|kdf|derive_data_encryption_key)\b",
    r"\.\s*derive(?:_key)?\s*\(",
)

_HKDF_AT_REST_PATTERNS = (
    r"\b(?:data[\s_-]*encryption[\s_-]*key|data_encryption_key|"
    r"wrapping[\s_-]*key|committedkey|commitment)\b",
    r"\b(?:message|frame|header)\b.{0,120}\b(?:encrypt|serializ|commit)",
)


def _is_capability_probe_text(text: str) -> bool:
    """Detect an explicit boolean/provider capability check from source text."""
    probe_symbol = re.search(
        r"\b(?:is(?:valid|supported|available)|supports\w*|\w+_supported)\s*\(",
        text, re.I,
    )
    boolean_returns = {
        match.group(1).lower()
        for match in re.finditer(r"\breturn\s+(true|false)\b", text, re.I)
    }
    only_if_probe = bool(
        re.search(r"\bonly_if\s*=", text, re.I)
        and re.search(r"(?:_supported|supported)\s*\(", text, re.I)
    )
    provider_not_available = bool(
        re.search(r"\b(?:providerornull|unusedkeyfactory|unusedkeyagreement)\b",
                  text, re.I)
        and re.search(
            r"\b(?:not available|unsupported|getinstance|provider\s*==\s*null)\b",
            text, re.I,
        )
    )
    unsupported_outcome = bool(
        probe_symbol
        and re.search(
            r"\b(?:does not support|not supported|unsupportedalgorithm|unsupported operation)\b",
            text, re.I,
        )
    )
    unsupported_catch_probe = bool(
        re.search(r"\bexcept\s+(?:\w+\.)*unsupportedalgorithm\b",
                  text, re.I)
        and len(boolean_returns) == 2
    )
    try_get_probe = bool(
        re.search(r"\btry\s*\{", text, re.I)
        and re.search(r"\bcatch\b", text, re.I)
        and re.search(r"\.\s*get(?:instance|digest)\s*\(", text, re.I)
        and len(boolean_returns) == 2
    )
    return bool(
        only_if_probe
        or provider_not_available
        or unsupported_outcome
        or unsupported_catch_probe
        or try_get_probe
        or (probe_symbol and len(boolean_returns) == 2)
    )

_CHECKSUM_PATTERNS = (
    r"\bnew\s+crc32\s*\(",
    r"\bcrc32\s*\.\s*getinstance\s*\(",
    r"\badler32\s*\.\s*getinstance\s*\(",
    r"\b(?:xxhash|xxh64|xxh32)\b",
)

_TRANSPORT_PATTERNS = (
    r"\b(?:sslsocket|sslengine|tlsconnection|tlsengine)\b",
    r"\b(?:sshclient|asyncssh)\b",
    r"\bparamiko\s*\.\s*transport\b",
    r"\b(?:socket|transport)\s*\.\s*(?:send|sendall|write)\s*\(",
)

_STORAGE_PATTERNS = (
    r"\b(?:fileoutputstream|files\s*\.\s*write|write_bytes|write_text)\b",
    r"\b(?:sqlite|jdbc|sharedpreferences|keychain|persistence|persist)\b",
    r"\b(?:largeblobstore|persistentaeskey|persistentkey)\b",
    r"\b(?:insert|update)\b.{0,80}\b(?:blob|ciphertext|encrypted)\b",
)

_CIPHER_OPERATION_PATTERNS = (
    r"\bcipher\s*\.\s*getinstance\s*\(",
    r"\.\s*(?:encrypt|decrypt)\s*\(",
)

_CONTEXTUAL_HINTS: dict[str, tuple[str, ...]] = {
    "Token_Signing": (
        r"\b(?:jwt|jws|jsonwebtoken|pyjwt|jjwt|jose)\b",
        r"\btoken\b",
    ),
    "Key_Exchange": (
        r"\b(?:keyagreement|ecdh|dh|ml-?kem|x25519|x448|shared[-_ ]?secret|encapsulat)\b",
    ),
    "Authentication_Signature": (
        r"\b(?:sign|verify|auth|fido2?|webauthn|ctap|credential|certificate|attest|signature)\b",
        r"\b(?:ecdsa|rsa|dsa|ed25519|ed448|ml-?dsa|slh-?dsa)\b",
    ),
    "Data_At_Rest_Encryption": (
        r"\b(?:keystore|keychain|storage|database|at[-_ ]?rest|disk|backup|persist)\b",
    ),
    "Data_In_Transit_Encryption": (
        r"\b(?:tls|ssl|ssh|handshake|transport|network|socket|record layer|jwe)\b",
    ),
    "Password_Hashing": (
        r"\b(?:password|passwd|passcode|pbkdf2|bcrypt|argon2|scrypt|kdf)\b",
    ),
    "Non_Security_Checksum": (
        r"\b(?:checksum|integrity|fingerprint|digest|crc)\b",
    ),
}


def _direct_usages_for_unit(
    unit: Any,
    primitive: str,
    ticket: Any = None,
    map_context: dict[str, Any] | None = None,
    *,
    enable_capability_probe: bool = False,
) -> set[str]:
    source_tool = str(_get(unit, "source_tool", "") or "")
    kind = str(_get(unit, "kind", "") or "")
    if kind == "knowledge" or source_tool in {
            "repo_map", "lookup_knowledge", "lookup_config", "crypto_fix"}:
        return set()
    text = _unit_text(unit, direct=True, ticket=ticket)
    if not text:
        return set()
    if enable_capability_probe and _is_capability_probe_text(text):
        return {"Capability_Probe"}
    full_text = _unit_text(unit, direct=False)
    unit_file = str(_get(unit, "file_path", "") or "")
    ticket_file = str(_get(ticket, "file", "") or "") if ticket is not None else ""
    same_file = bool(unit_file and ticket_file and unit_file == ticket_file)
    protocol_usage = (
        map_context.get("protocol_usage")
        if isinstance(map_context, dict)
        and isinstance(map_context.get("protocol_usage"), dict)
        else {}
    )
    protocols = set(protocol_usage.get("protocols") or [])
    target_context = "\n".join((
        str(protocol_usage.get("target_line") or ""),
        str(protocol_usage.get("target_method") or ""),
    ))

    usages: set[str] = set()
    signature_primitive = primitive in SIGNATURE_PRIMITIVES or primitive == "HMAC"

    # Key-generation sites often have no downstream sign/encrypt call in the
    # immediate window.  Accept the same-file class declaration/docstring plus
    # its own method as direct evidence, while keeping generic keygen classes
    # (for example generic RSA JWK generation) unresolved.
    if (same_file and primitive in SIGNATURE_PRIMITIVES
            and re.search(
                r"\b(?:signature\s+algorithms?|signaturealg|basesignaturealg)\b",
                full_text, re.I)
            and re.search(
                r"\bdef\s+(?:sign|verify)\s*\(|\b(?:sign|verify)\s*\(",
                full_text, re.I)):
        usages.add("Authentication_Signature")
    if (same_file and primitive == "RSA"
            and re.search(
                r"\b(?:rsa\s+key\s+wrapping|key\s+wrapping|basekeymanagementalg|wrap_key)\b",
                full_text, re.I)
            and re.search(r"\b(?:def\s+)?wrap_key\s*\(", full_text, re.I)):
        usages.add("Key_Exchange")
    token_signing = _matches(_TOKEN_SIGNING_PATTERNS, text)
    if not token_signing and "jwts" in text and "signwith" in text:
        token_signing = True

    context_text = ""
    if (signature_primitive
            and same_file
            and isinstance(map_context, dict)):
        context_parts = []
        for key in ("imports", "classes"):
            value = map_context.get(key) or []
            if isinstance(value, str):
                context_parts.append(value)
            else:
                context_parts.extend(str(item) for item in value)
        context_text = "\n".join(context_parts).lower()

    if (not token_signing
            and signature_primitive
            and context_text
            and _JWT_LIBRARY_CONTEXT_RE.search(context_text)
            and _matches(_JWT_OPERATION_PATTERNS, text)):
        token_signing = True
    if (not token_signing
            and signature_primitive
            and re.search(r"rfc\s*7518|\bjwa\b", text, re.I)
            and re.search(r"\bhmac\b|\bsecretkeyspec\b", text, re.I)
            and re.search(r"\b(?:sign|verify)\b|def\s+sign|def\s+verify", text, re.I)):
        token_signing = True
    if (not token_signing
            and signature_primitive
            and re.search(r"\b(?:jwkerror|jwk_dict|jsonwebkey|process_jwk)\b", text, re.I)
            and re.search(r"\bhmac\b", text, re.I)
            and re.search(r"\b(?:sign|verify)\b|def\s+sign|def\s+verify", text, re.I)):
        token_signing = True
    if token_signing and signature_primitive:
        usages.add("Token_Signing")

    single_purpose_signature = False
    if primitive in _SINGLE_PURPOSE_SIGNATURE_PATTERNS:
        single_purpose_signature = _matches(
            _SINGLE_PURPOSE_SIGNATURE_PATTERNS[primitive], text)
    if (not token_signing
            and primitive in SIGNATURE_PRIMITIVES
            and (_matches(_SIGNATURE_PATTERNS, text) or single_purpose_signature)):
        usages.add("Authentication_Signature")

    if (primitive in HASH_PRIMITIVES or primitive == "HMAC"):
        rfc_text = f"{text}\n{unit_file.lower()}"
        if (re.search(r"rfc[\s_-]?6979", rfc_text, re.I)
                and re.search(r"\bhmac\b", text, re.I)):
            usages.add("Authentication_Signature")

    # Protocol/method context for hash/applet authentication.  This only uses
    # same-file method evidence collected by RepoMap; class names or repo names
    # alone never enter this branch.
    if (primitive in HASH_PRIMITIVES
            and same_file
            and protocol_usage.get("hash_auth_methods")
            and (protocols or protocol_usage.get("crypto_context"))):
        usages.add("Authentication_Signature")

    # Explicit DH algorithm APIs are key-exchange evidence; generic
    # KeyFactory.getInstance(jcaName) without a literal algorithm stays out.
    if primitive == "DH" and re.search(
            r"(?:(?:keyfactory|keypairgenerator|keyagreement)\s*\.\s*getinstance\s*\("
            r"[^)]*[\"'][^\"']*dh[^\"']*[\"']|dhpublickeyspec|dhparameterspec)",
            text, re.I):
        usages.add("Key_Exchange")

    # ECDH keypairs whose same-file context explicitly names a KeyAgreement
    # API and an agreement key are direct key-exchange evidence.
    if (primitive == "ECDH"
            and same_file
            and protocol_usage.get("key_agreement_api")
            and re.search(r"key\s*agreement|keyagreement", target_context, re.I)):
        usages.add("Key_Exchange")

    # FIDO2/JavaCard credential keypairs are authentication keys when the
    # same file contains an explicit signature API and credential context.
    if (primitive in {"ECDSA", "RSA"}
            and same_file
            and protocol_usage.get("signature_api")
            and protocol_usage.get("credential_context")
            and re.search(r"(?:credential|credkey|ec\s*key\s*pair|attester|signing)",
                         target_context, re.I)
            and re.search(r"\b(?:keypair|keybuilder|buildkey)", target_context, re.I)):
        usages.add("Authentication_Signature")

    key_exchange = (
        _matches(_KEY_EXCHANGE_PATTERNS, text)
        or _matches(_KEM_PATTERNS, text)
    )
    if key_exchange and (primitive in KEM_PRIMITIVES or primitive in DH_PRIMITIVES):
        usages.add("Key_Exchange")

    if (primitive in PASSWORD_HASH_PRIMITIVES
            and _matches(_EXPANSION_PASSWORD_PATTERNS, text)):
        usages.add("Password_Hashing")
    if _matches(_PASSWORD_PATTERNS, text) and (
            primitive in HASH_PRIMITIVES or primitive == "HMAC"):
        usages.add("Password_Hashing")
    if primitive in HASH_PRIMITIVES and _matches(_CHECKSUM_PATTERNS, text):
        usages.add("Non_Security_Checksum")

    encryption_primitive = primitive in (SYMMETRIC_PRIMITIVES - {"HMAC"})
    if encryption_primitive:
        if _matches(_TRANSPORT_PATTERNS, text):
            usages.add("Data_In_Transit_Encryption")
        if (same_file and "otr" in protocols
                and re.search(r"\baes\b|\bcipher\b|\bencrypt\b|\bdecrypt\b", text, re.I)):
            usages.add("Data_In_Transit_Encryption")
        if (same_file and "jwe" in protocols
                and re.search(r"\b(?:aesgcm|aes|cipher|encrypt|decrypt)\b", text, re.I)
                and re.search(r"\b(?:compact_serialization|protected_header|ciphertext_tag|aad|jwe)\b",
                              text, re.I)):
            usages.add("Data_In_Transit_Encryption")
        if (_matches(_CIPHER_OPERATION_PATTERNS, text)
                and _matches(_STORAGE_PATTERNS, text)):
            usages.add("Data_At_Rest_Encryption")
    if (primitive == "HKDF"
            and _matches(_HKDF_DERIVATION_PATTERNS, text)
            and (_matches(_HKDF_AT_REST_PATTERNS, text)
                 or _matches(_STORAGE_PATTERNS, text))):
        usages.add("Data_At_Rest_Encryption")
    return usages


def _contextual_usage_allowed(usage: str, primitive: str) -> bool:
    if primitive in {"", "UNKNOWN"}:
        return True
    if usage in {"Authentication_Signature", "Token_Signing"}:
        return primitive in SIGNATURE_PRIMITIVES or primitive == "HMAC"
    if usage == "Key_Exchange":
        return primitive in KEM_PRIMITIVES or primitive in DH_PRIMITIVES
    if usage == "Password_Hashing":
        return (primitive in HASH_PRIMITIVES or primitive == "HMAC"
                or primitive in PASSWORD_HASH_PRIMITIVES)
    if usage == "Non_Security_Checksum":
        return primitive in HASH_PRIMITIVES
    if usage in {"Data_At_Rest_Encryption", "Data_In_Transit_Encryption"}:
        return (primitive in (SYMMETRIC_PRIMITIVES - {"HMAC"})
                or (usage == "Data_At_Rest_Encryption" and primitive == "HKDF"))
    return True


def _contextual_usages_for_unit(unit: Any, primitive: str = "") -> set[str]:
    source_tool = str(_get(unit, "source_tool", "") or "")
    kind = str(_get(unit, "kind", "") or "")
    if kind == "knowledge" or source_tool in {
            "repo_map", "lookup_knowledge", "crypto_fix"}:
        return set()
    text = _unit_text(unit, direct=False).lower()
    if not text:
        return set()
    out: set[str] = set()
    for usage, patterns in _CONTEXTUAL_HINTS.items():
        if _contextual_usage_allowed(usage, primitive) and _matches(patterns, text):
            out.add(usage)
    return out


def _normalize_candidates(candidates: Iterable[Any]) -> list[UsageCandidate]:
    out: list[UsageCandidate] = []
    seen: set[str] = set()
    for item in candidates or []:
        if isinstance(item, UsageCandidate):
            usage = normalize_usage(item.usage)
            ids = list(item.evidence_ids)
            confidence = float(item.confidence or 0.0)
            cue = str(item.cue or "")
            legacy = bool(item.legacy)
        elif isinstance(item, str):
            usage = normalize_usage(item)
            ids, confidence, cue, legacy = [], 0.0, "", False
        elif isinstance(item, dict):
            usage = normalize_usage(item.get("usage"))
            raw_ids = item.get("evidence_ids") or item.get("evidence") or []
            ids = [str(x) for x in (raw_ids if isinstance(raw_ids, list) else [raw_ids]) if x]
            try:
                confidence = float(item.get("confidence") or 0.0)
            except (TypeError, ValueError):
                confidence = 0.0
            cue = str(item.get("cue") or "")
            legacy = bool(item.get("legacy", False))
        else:
            continue
        if usage is None or usage == "Unknown" or usage in seen:
            continue
        seen.add(usage)
        out.append(UsageCandidate(
            usage, ids, max(0.0, min(1.0, confidence)), cue, legacy,
        ))
    return out


def _candidate_recall_score(
    candidate: UsageCandidate,
    *,
    source: str,
    valid_ids: list[str],
    invalid_ids: list[str],
    direct_ids: list[str],
    contextual_ids: list[str],
) -> tuple[float, list[str]]:
    # A valid candidate starts at the low recall floor. Evidence and model
    # confidence may raise recall, but they are not used by the decision gate.
    score = 0.10
    reasons = ["valid_candidate"]
    if source in {"model", "legacy_model"} and candidate.confidence > 0:
        score += 0.05 * candidate.confidence
        reasons.append("model_confidence_hint")
    if valid_ids:
        score += 0.20
        reasons.append("cited_evidence")
    if direct_ids:
        score += 0.40
        reasons.append("direct_evidence")
    if contextual_ids:
        score += 0.20
        reasons.append("contextual_evidence")
    if source == "knowledge":
        score += 0.05
        reasons.append("knowledge_hint")
    if invalid_ids:
        reasons.append("invalid_citation_ignored")
    return round(min(1.0, score), 4), reasons


def _source_evidence(evidence: Iterable[Any]) -> list[Any]:
    out = []
    for unit in evidence or []:
        kind = str(_get(unit, "kind", "") or "")
        tool = str(_get(unit, "source_tool", "") or "")
        # ``crypto_fix`` units document deterministic repairs to crypto fact
        # fields.  They are intentionally kept out of usage attribution: a
        # repaired line is not independent usage evidence and must never
        # bypass the usage decision gate.
        if kind == "knowledge" or tool in {"lookup_knowledge", "crypto_fix"}:
            continue
        out.append(unit)
    return out


def resolve_usage_evidence(
    ticket: Any,
    fact: dict[str, Any] | Any,
    candidates: Iterable[Any],
    evidence: Iterable[Any],
    map_context: dict[str, Any] | None = None,
    knowledge_evidence: Iterable[Any] | None = None,
    *,
    recall_threshold: float = DEFAULT_RECALL_THRESHOLD,
    enable_capability_probe: bool = False,
) -> UsageEvidenceDecision:
    """Apply the recall gate and strict evidence decision gate."""
    threshold = max(0.0, min(1.0, float(recall_threshold)))
    primitive = str(_get(fact, "primitive", "") or "")
    source_units = _source_evidence(evidence)
    helper_symbol = _helper_symbol(ticket, map_context)
    ticket_file = str(_get(ticket, "file", "") or "")
    filtered_units: list[Any] = []
    for unit in source_units:
        source_tool = str(_get(unit, "source_tool", "") or "")
        unit_file = str(_get(unit, "file_path", "") or "")
        if not helper_symbol:
            if source_tool == "find_calls":
                continue
            if (source_tool == "inspect_code_window"
                    and unit_file
                    and unit_file != ticket_file):
                continue
        filtered_units.append(unit)
    source_units = filtered_units
    by_id = {
        str(_get(unit, "evidence_id", "") or ""): unit
        for unit in source_units
        if str(_get(unit, "evidence_id", "") or "")
    }

    direct_by_usage: dict[str, list[str]] = {}
    contextual_by_usage: dict[str, list[str]] = {}
    for unit in source_units:
        eid = str(_get(unit, "evidence_id", "") or "")
        if not eid:
            continue
        for usage in _direct_usages_for_unit(
                unit, primitive, ticket=ticket, map_context=map_context,
                enable_capability_probe=enable_capability_probe):
            direct_by_usage.setdefault(usage, [])
            if eid not in direct_by_usage[usage]:
                direct_by_usage[usage].append(eid)
        for usage in _contextual_usages_for_unit(unit, primitive):
            if usage in direct_by_usage and eid in direct_by_usage[usage]:
                continue
            contextual_by_usage.setdefault(usage, [])
            if eid not in contextual_by_usage[usage]:
                contextual_by_usage[usage].append(eid)

    raw_candidates = _normalize_candidates(candidates)
    kb_candidates = _normalize_candidates(
        knowledge_usage_candidates(knowledge_evidence))

    candidate_records: dict[str, dict[str, Any]] = {}

    def add_candidate(
        item: UsageCandidate,
        source: str,
        *,
        kb_hint: bool = False,
    ) -> None:
        usage = item.usage
        if source == "knowledge":
            valid_ids = []
            invalid_ids = []
        else:
            valid_ids = [eid for eid in item.evidence_ids if eid in by_id]
            invalid_ids = [eid for eid in item.evidence_ids if eid not in by_id]
        direct_ids = list(direct_by_usage.get(usage, []))
        contextual_ids = [
            eid for eid in contextual_by_usage.get(usage, []) if eid not in direct_ids
        ]
        weak_ids = list(valid_ids) if not direct_ids and not contextual_ids else []
        score, reasons = _candidate_recall_score(
            item,
            source=source,
            valid_ids=valid_ids,
            invalid_ids=invalid_ids,
            direct_ids=direct_ids,
            contextual_ids=contextual_ids,
        )
        record = candidate_records.get(usage)
        if record is None:
            record = {
                "usage": usage,
                "sources": [],
                "recall_score": 0.0,
                "recall_reasons": [],
                "evidence_ids": [],
                "invalid_evidence_ids": [],
                "model_confidence": None,
                "cue": "",
                "legacy": False,
                "knowledge_hint": bool(kb_hint),
                "knowledge_ids": [],
                "direct_ids": [],
                "contextual_ids": [],
                "weak_ids": [],
            }
            candidate_records[usage] = record
        if source not in record["sources"]:
            record["sources"].append(source)
        record["recall_score"] = max(record["recall_score"], score)
        for reason in reasons:
            if reason not in record["recall_reasons"]:
                record["recall_reasons"].append(reason)
        for key, values in (
            ("evidence_ids", valid_ids),
            ("invalid_evidence_ids", invalid_ids),
            ("direct_ids", direct_ids),
            ("contextual_ids", contextual_ids),
            ("weak_ids", weak_ids),
        ):
            for eid in values:
                if eid not in record[key]:
                    record[key].append(eid)
        if source == "knowledge":
            for eid in item.evidence_ids:
                if eid not in record["knowledge_ids"]:
                    record["knowledge_ids"].append(eid)
        if source in {"model", "legacy_model"} and item.confidence > 0 and (
                record["model_confidence"] is None
                or item.confidence > float(record["model_confidence"])):
            record["model_confidence"] = item.confidence
        if item.cue and not record["cue"]:
            record["cue"] = item.cue
        record["legacy"] = bool(record["legacy"] or item.legacy)

    for item in raw_candidates:
        add_candidate(item, "legacy_model" if item.legacy else "model")
    for item in kb_candidates:
        add_candidate(item, "knowledge", kb_hint=True)

    # Direct/contextual evidence can recall a usage even when the synthesis
    # model missed it. This is candidate generation only; the decision gate
    # still evaluates it with the same direct-evidence rules.
    for usage in sorted(set(direct_by_usage) | set(contextual_by_usage)):
        if usage not in candidate_records:
            add_candidate(
                UsageCandidate(usage, [], 0.0, f"evidence_discovered:{usage}"),
                "evidence_discovered",
            )

    accepted: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    invalid_evidence_ids: list[str] = []
    for usage, record in candidate_records.items():
        for eid in record["invalid_evidence_ids"]:
            if eid not in invalid_evidence_ids:
                invalid_evidence_ids.append(eid)
        if float(record["recall_score"]) >= threshold:
            accepted.append(record)
        else:
            skipped.append({
                "usage": usage,
                "recall_score": record["recall_score"],
                "recall_reasons": list(record["recall_reasons"]),
                "reason": "below_recall_threshold",
            })

    direct_support: dict[str, list[str]] = {}
    contextual_support: dict[str, list[str]] = {}
    weak_support: dict[str, list[str]] = {}
    for record in accepted:
        usage = record["usage"]
        if record["direct_ids"]:
            direct_support[usage] = list(record["direct_ids"])
        if record["contextual_ids"]:
            contextual_support[usage] = list(record["contextual_ids"])
        if record["weak_ids"]:
            weak_support[usage] = list(record["weak_ids"])

    conflicts: list[dict[str, Any]] = []
    direct_usages = sorted(direct_support)
    for i, left in enumerate(direct_usages):
        for right in direct_usages[i + 1:]:
            if left == right:
                continue
            conflicts.append({
                "type": "equal_strength_direct",
                "blocking": True,
                "usages": [left, right],
                "evidence_ids": {
                    left: list(direct_support[left]),
                    right: list(direct_support[right]),
                },
            })

    if len(direct_usages) == 1:
        winner = direct_usages[0]
        for other, ids in sorted(contextual_support.items()):
            if other != winner:
                conflicts.append({
                    "type": "direct_vs_contextual",
                    "blocking": False,
                    "usages": [winner, other],
                    "evidence_ids": {winner: list(direct_support[winner]), other: list(ids)},
                })
        resolution = UsageResolution(
            winner,
            "evidence_v2_direct",
            "unique_direct_evidence",
            list(direct_support[winner]),
            0.90,
            "exactly one usage candidate is supported by direct source evidence",
        )
        return UsageEvidenceDecision(
            resolution=resolution,
            status="resolved",
            value=winner,
            recall_threshold=threshold,
            candidates=accepted,
            direct_support=direct_support,
            contextual_support=contextual_support,
            weak_support=weak_support,
            conflicts=conflicts,
            invalid_evidence_ids=invalid_evidence_ids,
            skipped_candidates=skipped,
        )

    if len(direct_usages) > 1:
        resolution = UsageResolution(
            None,
            "evidence_v2_ambiguous",
            "conflicting_direct_evidence",
            [],
            0.0,
            "multiple usage candidates have direct source evidence: "
            + ", ".join(direct_usages),
            manual_review=True,
        )
        return UsageEvidenceDecision(
            resolution=resolution,
            status="ambiguous",
            value=None,
            recall_threshold=threshold,
            candidates=accepted,
            direct_support=direct_support,
            contextual_support=contextual_support,
            weak_support=weak_support,
            conflicts=conflicts,
            invalid_evidence_ids=invalid_evidence_ids,
            skipped_candidates=skipped,
        )

    # No direct evidence. Multiple plausible contextual hypotheses are
    # ambiguous; a single contextual hypothesis is still insufficient.
    contextual_usages = sorted(contextual_support)
    for i, left in enumerate(contextual_usages):
        for right in contextual_usages[i + 1:]:
            conflicts.append({
                "type": "multiple_contextual",
                "blocking": True,
                "usages": [left, right],
                "evidence_ids": {
                    left: list(contextual_support[left]),
                    right: list(contextual_support[right]),
                },
            })

    if len(contextual_usages) > 1:
        resolution = UsageResolution(
            None,
            "evidence_v2_ambiguous",
            "multiple_contextual_candidates",
            [],
            0.0,
            "multiple usage hypotheses have contextual support but no direct evidence: "
            + ", ".join(contextual_usages),
            manual_review=True,
        )
        status = "ambiguous"
    elif len(contextual_usages) == 1:
        resolution = UsageResolution(
            None,
            "evidence_v2_insufficient",
            "context_only_no_direct",
            list(contextual_support[contextual_usages[0]]),
            0.0,
            f"context supports {contextual_usages[0]} but no direct source evidence exists",
            manual_review=True,
        )
        status = "insufficient"
    else:
        resolution = UsageResolution(
            None,
            "unknown",
            "no_supported_direct_candidate",
            [],
            0.0,
            "no usage candidate has direct source evidence",
            manual_review=True,
        )
        status = "insufficient"

    return UsageEvidenceDecision(
        resolution=resolution,
        status=status,
        value=None,
        recall_threshold=threshold,
        candidates=accepted,
        direct_support=direct_support,
        contextual_support=contextual_support,
        weak_support=weak_support,
        conflicts=conflicts,
        invalid_evidence_ids=invalid_evidence_ids,
        skipped_candidates=skipped,
    )


_GENERIC_HELPER_NAMES = {
    "getinstance", "init", "update", "dofinal", "dophase", "encrypt",
    "decrypt", "sign", "verify", "generate", "get", "set", "run",
    "build", "buildkey", "secretkeyspec", "keypair", "keypairgenerator",
    "keyfactory", "signature", "cipher", "mac", "messagedigest",
    "keyagreement", "secretkey", "publickey", "privatekey", "keys",
    "generatekey", "generatekeypair", "len",
    "return", "if", "else", "for", "while", "try", "catch", "switch",
    "case", "throw", "new", "class", "interface", "enum", "public",
    "private", "protected", "static", "final", "void", "int", "long",
    "byte", "boolean", "string", "object", "this", "self", "super",
    "import", "package", "null", "true", "false",
}

_HELPER_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _valid_helper(value: str) -> str:
    value = str(value or "").strip()
    if not value or not _HELPER_IDENTIFIER.match(value):
        return ""
    if value.lower() in _GENERIC_HELPER_NAMES:
        return ""
    return value


def _helper_symbol(ticket: Any, map_context: dict[str, Any] | None) -> str:
    scope = ""
    if isinstance(map_context, dict):
        scope = _valid_helper(str(map_context.get("enclosing_scope") or ""))
    if scope:
        return scope
    candidate = _get(ticket, "candidate", {}) or {}
    call = str(_get(candidate, "call", "") or "").strip()
    if call:
        tail = re.split(r"[.!#]", call)[-1].split("(")[0].strip()
        tail = _valid_helper(tail)
        if tail:
            return tail
    return ""


def _caller_locations(evidence: Iterable[Any], helper: str = "") -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for unit in evidence or []:
        tool = str(_get(unit, "source_tool", "") or "")
        if tool != "find_calls":
            continue
        text = str(_get(unit, "raw_code", "") or "")
        if helper and not re.search(rf"\b{re.escape(helper)}\s*\(", text, re.I):
            continue
        for match in re.finditer(r"([A-Za-z0-9_./-]+\.(?:java|py)):(\d+):", text):
            item = (match.group(1), int(match.group(2)))
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def _covered_by_window(file_path: str, line: int, evidence: Iterable[Any],
                       ticket: Any = None) -> bool:
    for unit in evidence or []:
        tool = str(_get(unit, "source_tool", "") or "")
        if tool not in {"preview", "inspect_code_window"}:
            continue
        if str(_get(unit, "file_path", "") or "") != file_path:
            continue
        if tool == "preview" and ticket is not None:
            try:
                ticket_line = int(_get(ticket, "line", 0) or 0)
            except (TypeError, ValueError):
                ticket_line = 0
            if ticket_line and abs(line - ticket_line) > 6:
                continue
        try:
            start = int(_get(unit, "start_line", 0) or 0)
            end = int(_get(unit, "end_line", 0) or 0)
        except (TypeError, ValueError):
            continue
        if tool == "inspect_code_window":
            try:
                focus_line = int(_get(unit, "focus_line", 0) or 0)
            except (TypeError, ValueError):
                focus_line = 0
            if focus_line:
                start = max(start, focus_line - 6)
                end = min(end, focus_line + 6)
        if start <= line <= end:
            return True
    return False


def build_usage_followups(
    ticket: Any,
    evidence: Iterable[Any],
    decision: UsageEvidenceDecision,
    *,
    map_context: dict[str, Any] | None = None,
    max_gaps: int = 2,
) -> list[dict[str, Any]]:
    """Build bounded, deterministic follow-up actions for non-resolved usage."""
    if decision.status == "resolved" or max_gaps <= 0:
        return []
    if any(
        conflict.get("blocking")
        and conflict.get("type") == "equal_strength_direct"
        for conflict in decision.conflicts
    ):
        return []
    units = list(evidence or [])
    actions: list[dict[str, Any]] = []
    helper = _helper_symbol(ticket, map_context)
    has_find_calls = any(
        str(_get(unit, "source_tool", "") or "") == "find_calls"
        and (not helper or re.search(
            rf"\b{re.escape(helper)}\s*\(",
            str(_get(unit, "raw_code", "") or ""),
            re.I,
        ))
        for unit in units
    )
    if helper and not has_find_calls:
        actions.append({
            "field": "usage",
            "gap_type": "usage_callers",
            "why": f"trace callers of {helper} to obtain usage context",
            "tool": "find_calls",
            "args": {"symbol": helper, "max_hits": 10},
        })

    for file_path, line in _caller_locations(units, helper):
        if _covered_by_window(file_path, line, units, ticket=ticket):
            continue
        actions.append({
            "field": "usage",
            "gap_type": "usage_caller_window",
            "why": f"inspect caller {file_path}:{line} for the crypto object's consumer",
            "tool": "inspect_code_window",
            "args": {"file": file_path, "line": line, "radius": 20},
        })
        break

    unresolved_usages = {
        item["usage"] for item in decision.candidates
        if item.get("usage") not in decision.direct_support
    }
    if unresolved_usages & {"Data_At_Rest_Encryption", "Data_In_Transit_Encryption"}:
        has_config = any(
            str(_get(unit, "source_tool", "") or "") == "lookup_config"
            and _matches(
                (r"\b(?:tls|ssl|protocol|transport|network|storage|database|"
                 r"persist|file|disk|backup)\b",),
                "\n".join((
                    str(_get(unit, "summary", "") or ""),
                    str(_get(unit, "raw_code", "") or ""),
                )).lower(),
            )
            for unit in units
        )
        if not has_config:
            actions.append({
                "field": "usage",
                "gap_type": "usage_protocol_config",
                "why": "inspect protocol/storage configuration for at-rest vs in-transit usage",
                "tool": "lookup_config",
                "args": {
                    "key_pattern": "(?:tls|ssl|protocol|transport|network|storage|database|persist)",
                },
            })

    return actions[:max(0, int(max_gaps))]
