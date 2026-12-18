"""Shared enums for the Q-EvoAudit data schemas.

Keep these values stable: they are the contract between the data module,
the system module, and the evaluation scripts. Add new members deliberately;
do not rename existing members without a schema version bump.
"""

from __future__ import annotations

from enum import Enum


class Language(str, Enum):
    PYTHON = "python"
    JAVA = "java"
    GO = "go"
    JAVASCRIPT = "javascript"


class Difficulty(str, Enum):
    L1_DIRECT = "L1_Direct"
    L2_WRAPPER = "L2_Wrapper"
    L3_CONFIG_DRIVEN = "L3_Config_Driven"
    L4_HARD_NEGATIVE = "L4_Hard_Negative"


class L4Subtype(str, Enum):
    NON_SECURITY_HASH = "NON_SECURITY_HASH"
    TEST_CODE = "TEST_CODE"
    DEAD_CODE = "DEAD_CODE"
    CAPABILITY_PROBE = "CAPABILITY_PROBE"
    COMMENT_OR_DOC = "COMMENT_OR_DOC"
    QUANTUM_SAFE = "QUANTUM_SAFE"


class DatasetSplit(str, Enum):
    SEED_DEV = "seed_dev"
    UNSEEN_TEST = "unseen_test"
    CONTROLLED = "controlled"


class Primitive(str, Enum):
    RSA = "RSA"
    ECDSA = "ECDSA"
    ECDH = "ECDH"
    DH = "DH"
    DSA = "DSA"
    ED25519 = "Ed25519"
    ED448 = "Ed448"
    X25519 = "X25519"
    AES = "AES"
    CHACHA20 = "ChaCha20"
    TRIPLE_DES = "3DES"
    DES = "DES"
    RC4 = "RC4"
    MD5 = "MD5"
    SHA1 = "SHA-1"
    SHA256 = "SHA-256"
    SHA384 = "SHA-384"
    SHA512 = "SHA-512"
    SHA3 = "SHA-3"
    HMAC = "HMAC"
    ML_KEM = "ML-KEM"
    ML_DSA = "ML-DSA"
    SLH_DSA = "SLH-DSA"
    UNKNOWN = "UNKNOWN"


class UsageContext(str, Enum):
    AUTHENTICATION_SIGNATURE = "Authentication_Signature"
    KEY_EXCHANGE = "Key_Exchange"
    DATA_AT_REST_ENCRYPTION = "Data_At_Rest_Encryption"
    DATA_IN_TRANSIT_ENCRYPTION = "Data_In_Transit_Encryption"
    PASSWORD_HASHING = "Password_Hashing"
    TOKEN_SIGNING = "Token_Signing"
    NON_SECURITY_CHECKSUM = "Non_Security_Checksum"
    CACHE_KEY = "Cache_Key"
    TEST_VECTOR = "Test_Vector"
    CAPABILITY_PROBE = "Capability_Probe"
    DOCUMENTATION = "Documentation"
    UNKNOWN = "Unknown"


class SecurityLevel(str, Enum):
    SAFE = "Safe"
    WEAK = "Weak"
    SAFE_IN_CONTEXT = "Safe_in_Context"
    QUANTUM_SAFE = "Quantum_Safe"
    WEAKENED_GROVER = "Weakened_Grover"
    VULNERABLE_SHOR = "Vulnerable_Shor"
    BROKEN_BOTH = "Broken_Both"
    NOT_APPLICABLE = "N/A"
    UNKNOWN = "Unknown"


class ReplacementAction(str, Enum):
    NO_CHANGE = "No_Change"
    UPGRADE_KEY_SIZE = "Upgrade_Key_Size"
    MIGRATE_TO_ML_KEM = "Migrate_To_ML-KEM"
    MIGRATE_TO_ML_DSA = "Migrate_To_ML-DSA"
    MIGRATE_TO_SLH_DSA = "Migrate_To_SLH-DSA"
    MIGRATE_TO_HYBRID = "Migrate_To_Hybrid"
    REPLACE_WEAK_HASH = "Replace_Weak_Hash"
    MANUAL_REVIEW = "Manual_Review"


class Resolution(str, Enum):
    RESOLVED = "Resolved"
    UNRESOLVED = "Unresolved"
    ABSTAIN = "Abstain"
    FAILED_EVIDENCE = "Failed_Evidence"


class EvidenceStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_CHECKED = "not_checked"


class ToolName(str, Enum):
    TRACE_SYMBOL_DEF = "trace_symbol_def"
    LOOKUP_CONFIG = "lookup_config"
    INSPECT_CODE_WINDOW = "inspect_code_window"
    GREP_REPO = "grep_repo"
    FIND_CALLS = "find_calls"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAIL = "fail"
    ABSTAIN = "abstain"


class ArtifactType(str, Enum):
    RULE = "rule"
    EXPERIENCE_CARD = "experience_card"
    PLAYBOOK = "playbook"


class GateStatus(str, Enum):
    PENDING = "pending"
    PASSED = "passed"
    REJECTED = "rejected"
    ROLLED_BACK = "rolled_back"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RepoRole(str, Enum):
    SEED = "seed"
    UNSEEN = "unseen"
    CONTROLLED = "controlled"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class PinStatus(str, Enum):
    TODO = "todo"
    PINNED = "pinned"
    NA = "n/a"


class MigrationEffort(str, Enum):
    """Engineering effort to perform the migration (human-judged, action layer)."""

    DROP_IN = "DROP_IN"
    PROTOCOL_CHANGE = "PROTOCOL_CHANGE"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class FactStatus(str, Enum):
    """Whether the fact layer is sufficient to drive the matrix."""

    COMPLETE = "Complete"
    INSUFFICIENT = "Insufficient"
