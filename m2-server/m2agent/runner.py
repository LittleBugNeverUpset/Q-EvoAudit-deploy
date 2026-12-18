"""M2 runner: one ticket -> model <-> tools -> JSON -> Evidence Verifier -> Trace.

The runner is model-agnostic. `DummyModel` is provided for wiring tests and for
smoke-running the harness without a GPU; a real local SLM only needs to
implement `generate(messages) -> str`.

Protocol (single JSON object per model turn):

  tool call:  {"action": "tool", "tool": "<name>", "args": {...}}
  final:      {"action": "final", "primitive": ..., "mode": ..., "curve": ...,
               "key_size": ..., "usage": ..., "confidence": ...,
               "evidence_file_line": "path:line", "evidence_quote": "exact text"}
  abstain:    {"action": "final", "resolution": "Abstain",
               "abstain_reason": "..."}

Any Resolved output must pass the deterministic Evidence Verifier; otherwise the
runner retries once and then records `resolution=Failed_Evidence`.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Protocol

from .schemas import (
    CostInfo,
    EvidenceStatus,
    ModelInfo,
    Outcome,
    Resolution,
    ToolName,
    Trace,
    TraceOutput,
    TraceStep,
    VerifierCheck,
    VerifierResult,
)
from .schemas.enums import Primitive, UsageContext
from .evidence_verifier import VERIFIER_VERSION, verify_trace_output
from .tools import BudgetExceeded, ToolError, Toolbox
from .cards import is_l4, render_cards, render_playbook, select_cards, select_playbook
from .policies import cards_by_id, first_matching_policy

MAX_TURNS = 12

# Bump whenever SYSTEM_PROMPT changes; traces record this value.
PROMPT_VERSION = "m2.v6"

SYSTEM_PROMPT = """You are a cryptography-migration auditor. You inspect a pinned repository and
decide, for ONE candidate call site, what cryptographic primitive is used, with which mode/curve
and key size, and for what purpose. You must ground every conclusion in source evidence.

Rules:
- Use the read-only tools to inspect code, find definitions, call sites, and config values.
- Never guess from names, file paths, or repository reputation. If you cannot see it, abstain.
- A Resolved answer MUST include `evidence_file_line` ("path:line") and `evidence_quote`
  copied verbatim from that line. A deterministic verifier will check it.
- Experience cards / playbooks, when present, are prior warnings from past audits. They
  are NOT source evidence: cite only code/config lines. They never override the L4 rule.
- Reply with a single JSON object and nothing else. No markdown fences.

Tool call format:
{"action": "tool", "tool": "<tool_name>", "args": {...}}

Final answer format:
{"action": "final", "primitive": "AES", "mode": "GCM", "curve": null, "key_size": 256,
 "usage": "Data_At_Rest_Encryption", "confidence": 0.0-1.0,
 "evidence_file_line": "path:line", "evidence_quote": "..."}

Abstain format:
{"action": "final", "resolution": "Abstain", "abstain_reason": "..."}

Allowed `primitive` values (use the primitive family, not the JWT/JCA identifier):
RSA, ECDSA, ECDH, DH, DSA, Ed25519, Ed448, X25519, AES, ChaCha20, 3DES, DES, RC4,
MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA-3, HMAC, ML-KEM, ML-DSA, SLH-DSA, UNKNOWN.
Aliases: HS256/HS384/HS512 -> HMAC; RS256/PS256 -> RSA; ES256/ES384/ES512 -> ECDSA;
EdDSA -> Ed25519.

Allowed `usage` values:
Authentication_Signature, Key_Exchange, Data_At_Rest_Encryption, Data_In_Transit_Encryption,
Password_Hashing, Token_Signing, Non_Security_Checksum, Cache_Key, Test_Vector,
Capability_Probe, Documentation, Unknown.

Ticket fields `difficulty` and `l4_subtype` are part of the evidence:
- difficulty L4_Hard_Negative or l4_subtype TEST_CODE means this is test/dead code.
  Its usage is usually Test_Vector; do NOT report production signing/encryption unless
  the surrounding code shows it is actually executed as production logic.
- `notes` may contain the locator's path classification; it is a hint, not proof.

Mode/curve conventions (follow the annotation guide):
- HMAC: `mode` = "HMAC-<HASH>" (e.g. HMAC-SHA256) ONLY when the hash is visible as a literal,
  constant, or a documented default you can cite. If digestmod/hash is a parameter or variable
  (e.g. `hmac.new(key, msg, hash_func)`), use JSON null. Do not infer a hash from a function name.
- Do not over-specify: if padding/curve/mode comes from a parameter or variable with no visible
  value, use null. Only fill values you can point to in the code.
- If mode/curve is not visible, use JSON null (never the string "Unknown"); never copy a code
  expression (e.g. `self.curve`) into `mode`/`curve`.
- AES: `mode` = GCM / CBC / CTR / ...; `key_size` in bits when visible.
- EC: put the curve in `curve` (P-256, P-384, P-521, secp256k1, ...); `key_size` stays null.
- RSA: `mode` = PKCS1v15 / PSS / OAEP when visible; `key_size` in bits.

Usage guidance:
- Authentication_Signature: signing/verifying non-token data, including auxiliary HMAC
  inside a signature implementation (e.g. RFC6979 nonce derivation).
- Token_Signing: issuing/verifying JWT/JWS/session tokens.
- Data_At_Rest_Encryption vs Data_In_Transit_Encryption: stored data vs transport.
- Key_Exchange: DH/ECDH/KEM agreement.
- If the window does not show the enclosing function/class or where the value comes from,
  call `inspect_code_window` or `grep_repo` before finalizing. Do not answer from the
  call site alone when usage depends on surrounding code.

Hard rule for L4 tickets:
- If `difficulty` is L4_Hard_Negative or `l4_subtype` is TEST_CODE, `usage` MUST be
  "Test_Vector". This is a RESOLVED answer, NOT an abstain: cite the annotated call line
  as evidence. You do not need to determine production usage, and you do not need a source
  line that literally says "test" — the ticket's path/difficulty is the justification.
"""

TOOL_DOCS = """Available tools (read-only, budgeted):
- inspect_code_window(file, line, radius=25): numbered source window around a line.
- grep_repo(pattern, glob=None, max_hits=20): regex search over source/config files.
- trace_symbol_def(symbol, from_file=None): find definition/assignment of a symbol.
- find_calls(symbol, max_hits=10): find call sites of a symbol.
- lookup_config(key_pattern, max_hits=10): find a config key in yaml/json/properties/toml/env/xml.
"""


class Model(Protocol):
    info: ModelInfo

    def generate(self, messages: list[dict[str, str]]) -> str: ...


class DummyModel:
    """Scripted model for harness tests; returns canned responses in order."""

    def __init__(self, responses: list[str], info: Optional[ModelInfo] = None) -> None:
        self.responses = list(responses)
        self.index = 0
        self.info = info or ModelInfo(
            name="dummy",
            hash="sha256:dummy",
            quant="none",
            backend="scripted",
            backend_version="0.1",
        )

    def generate(self, messages: list[dict[str, str]]) -> str:
        if self.index >= len(self.responses):
            raise RuntimeError("DummyModel ran out of scripted responses")
        response = self.responses[self.index]
        self.index += 1
        return response


def _get(ticket: Any, key: str, default: Any = None) -> Any:
    if isinstance(ticket, dict):
        return ticket.get(key, default)
    return getattr(ticket, key, default)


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


def build_messages(
    ticket: Any,
    preview: str,
    *,
    cards: Optional[list[dict[str, Any]]] = None,
    playbooks: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, str]]:
    candidate = _get(ticket, "candidate", {}) or {}
    if not isinstance(candidate, dict):
        candidate = candidate.model_dump()
    ticket_view = {
        "ticket_id": _get(ticket, "ticket_id"),
        "repo_id": _get(ticket, "repo_id"),
        "file": _get(ticket, "file"),
        "line": _get(ticket, "line"),
        "language": _get(ticket, "language"),
        "difficulty": _get(ticket, "difficulty"),
        "l4_subtype": _get(ticket, "l4_subtype"),
        "notes": _get(ticket, "notes"),
        "candidate": candidate,
    }

    experience = ""
    if not is_l4(ticket):
        context = "\n".join(str(x) for x in (
            _get(ticket, "file"), _get(ticket, "notes"),
            candidate.get("call") if isinstance(candidate, dict) else "", preview,
        ) if x).lower()
        hint = str(candidate.get("primitive") or "UNKNOWN") if isinstance(candidate, dict) else "UNKNOWN"
        chosen_cards = select_cards(cards or [], hint, context, top_k=3)
        chosen_playbook = select_playbook(playbooks or [], hint, context)
        if chosen_cards:
            experience += (
                "\n\nExperience cards (prior warnings, NOT evidence; they never override "
                "the L4 rule):\n" + render_cards(chosen_cards)
            )
        if chosen_playbook:
            experience += "\n\n" + render_playbook(chosen_playbook)

    user = (
        "Ticket:\n"
        + json.dumps(ticket_view, ensure_ascii=False, indent=2)
        + "\n\nInitial window:\n"
        + preview
        + experience
        + "\n\n"
        + TOOL_DOCS
        + "\nDecide whether the candidate's primitive/mode/key size/usage can be determined. "
        "Call a tool if needed, then emit the final JSON."
    )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user},
    ]


def _clean_mode(value, quote=None):
    """Normalise mode/curve: no "Unknown", no code expressions, no unevidenced HMAC hash.

    The annotation guide only allows `HMAC-<HASH>` when the hash is visible. If the
    model cites a line such as `hmac.new(key, msg, self.hash_alg)` and claims
    HMAC-SHA256, the evidence does not support the hash -> null.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        return value
    text = value.strip()
    if text.lower() in {"unknown", "none", "null", "n/a", "na", "-", ""}:
        return None
    if any(ch in text for ch in "()."):
        return None
    if text.lower().startswith("hmac-") and quote is not None:
        evidence = (quote or "").lower()
        tokens = ("sha1", "sha224", "sha256", "sha384", "sha512", "sha3", "md5",
                  "hs256", "hs384", "hs512", "hmacsha")
        if not any(tok in evidence for tok in tokens):
            return None
    return text

def _verifier_result(result) -> VerifierResult:
    return VerifierResult(
        status=EvidenceStatus.PASSED if result.passed else EvidenceStatus.FAILED,
        checks=[VerifierCheck(name=c.name, passed=c.passed, detail=c.detail) for c in result.checks],
        checked_at=datetime.now(timezone.utc),
        verifier_version=VERIFIER_VERSION,
    )


def _abstain_trace(
    *,
    ticket: Any,
    model: Model,
    prompt_version: str,
    steps: list[TraceStep],
    reason: str,
    run_id: str,
    started_at: datetime,
) -> Trace:
    output = TraceOutput(
        resolution=Resolution.ABSTAIN,
        abstain_reason=reason,
        evidence_status=EvidenceStatus.NOT_CHECKED,
        tool_steps=len(steps),
    )
    verifier = VerifierResult(
        status=EvidenceStatus.NOT_CHECKED,
        checks=[],
        checked_at=datetime.now(timezone.utc),
        verifier_version=VERIFIER_VERSION,
    )
    return Trace(
        run_id=run_id,
        ticket_id=_get(ticket, "ticket_id"),
        model=model.info,
        prompt_version=prompt_version,
        steps=steps,
        output=output,
        verifier=verifier,
        outcome=Outcome.ABSTAIN,
        cost=CostInfo(latency_ms=0),
        started_at=started_at,
        finished_at=datetime.now(timezone.utc),
    )


def run_ticket(
    ticket: Any,
    repo_root: str | Path,
    model: Model,
    *,
    toolbox: Optional[Toolbox] = None,
    max_tool_steps: int = 4,
    prompt_version: str = PROMPT_VERSION,
    run_id: Optional[str] = None,
    verifier_retries: int = 1,
    l4_retries: int = 1,
    now: Optional[datetime] = None,
    cards: Optional[list[dict[str, Any]]] = None,
    playbooks: Optional[list[dict[str, Any]]] = None,
    policies: Optional[list[dict[str, Any]]] = None,
) -> Trace:
    started_at = now or datetime.now(timezone.utc)
    wall_start = time.monotonic()
    run_id = run_id or f"{_get(ticket, 'ticket_id')}-{uuid.uuid4().hex[:8]}"
    box = toolbox or Toolbox(repo_root, max_calls=max_tool_steps)

    file_rel = _get(ticket, "file")
    line = int(_get(ticket, "line"))
    preview = box.preview(file_rel, line, radius=25)
    messages = build_messages(ticket, preview, cards=cards, playbooks=playbooks)
    steps: list[TraceStep] = []
    turns = 0

    while turns < MAX_TURNS:
        turns += 1
        raw = model.generate(messages)
        payload = _extract_json(raw)
        if payload is None:
            messages.append({"role": "assistant", "content": raw})
            messages.append(
                {"role": "user", "content": "Your reply was not valid JSON. Emit one JSON object."}
            )
            continue

        action = payload.get("action")
        if action == "tool":
            if len(steps) >= max_tool_steps:
                messages.append({"role": "assistant", "content": raw})
                messages.append(
                    {"role": "user", "content": "Tool budget exhausted. Emit the final JSON now."}
                )
                continue
            tool_name = payload.get("tool")
            args = payload.get("args") or {}
            t0 = time.monotonic()
            try:
                observation = box.call(tool_name, args)
            except BudgetExceeded as exc:
                observation = f"ERROR: {exc}"
            except ToolError as exc:
                observation = f"ERROR: {exc}"
            latency = int((time.monotonic() - t0) * 1000)
            try:
                tool_enum = ToolName(tool_name)
            except ValueError:
                tool_enum = ToolName.INSPECT_CODE_WINDOW
            steps.append(
                TraceStep(
                    step=len(steps) + 1,
                    tool=tool_enum,
                    args=args,
                    observation=observation,
                    latency_ms=latency,
                )
            )
            messages.append({"role": "assistant", "content": raw})
            messages.append(
                {"role": "user", "content": f"Observation from {tool_name}:\n{observation}"}
            )
            continue

        if action == "final" or "primitive" in payload or "abstain_reason" in payload:
            # Explicit abstain
            if payload.get("resolution") in ("Abstain", "Failed_Evidence"):
                return _abstain_trace(
                    ticket=ticket, model=model, prompt_version=prompt_version, steps=steps,
                    reason=payload.get("abstain_reason") or "model abstained",
                    run_id=run_id, started_at=started_at,
                )
            difficulty = str(getattr(_get(ticket, "difficulty"), "value", _get(ticket, "difficulty")))
            subtype = str(getattr(_get(ticket, "l4_subtype"), "value", _get(ticket, "l4_subtype")))
            is_l4 = difficulty.endswith("L4_Hard_Negative") or subtype.endswith("TEST_CODE")
            if is_l4 and payload.get("usage") != "Test_Vector":
                if l4_retries > 0:
                    l4_retries -= 1
                    messages.append({"role": "assistant", "content": raw})
                    messages.append({"role": "user", "content":
                        "This ticket is an L4 test-code decoy (difficulty=L4_Hard_Negative or "
                        "l4_subtype=TEST_CODE). `usage` MUST be \"Test_Vector\". Re-emit the final JSON."})
                    continue
                return _abstain_trace(
                    ticket=ticket, model=model, prompt_version=prompt_version, steps=steps,
                    reason="L4 decoy not classified as Test_Vector", run_id=run_id, started_at=started_at,
                )

            if not payload.get("evidence_file_line") or not payload.get("evidence_quote"):
                if verifier_retries > 0:
                    verifier_retries -= 1
                    messages.append({"role": "assistant", "content": raw})
                    messages.append(
                        {"role": "user", "content":
                         "Resolved answers need evidence_file_line and evidence_quote. "
                         "Call a tool to find the exact line, then emit final JSON."}
                    )
                    continue
                return _abstain_trace(
                    ticket=ticket, model=model, prompt_version=prompt_version, steps=steps,
                    reason="missing evidence fields", run_id=run_id, started_at=started_at,
                )

            result = verify_trace_output(
                repo_root,
                {
                    "evidence_file_line": payload.get("evidence_file_line"),
                    "evidence_quote": payload.get("evidence_quote"),
                },
            )
            if not result.passed and verifier_retries > 0:
                verifier_retries -= 1
                messages.append({"role": "assistant", "content": raw})
                messages.append(
                    {"role": "user", "content":
                     f"Evidence verification failed: {result.reason}. "
                     "Re-read the cited line and emit final JSON with a quote that appears there."}
                )
                continue

            try:
                output = TraceOutput(
                    primitive=payload.get("primitive"),
                    mode=_clean_mode(payload.get("mode"), payload.get("evidence_quote")),
                    curve=_clean_mode(payload.get("curve")),
                    key_size=payload.get("key_size"),
                    usage=payload.get("usage"),
                    resolution=Resolution.RESOLVED if result.passed else Resolution.FAILED_EVIDENCE,
                    evidence_file_line=payload.get("evidence_file_line"),
                    evidence_quote=payload.get("evidence_quote"),
                    evidence_status=EvidenceStatus.PASSED if result.passed else EvidenceStatus.FAILED,
                    abstain_reason=None if result.passed else f"evidence verification failed: {result.reason}",
                    tool_steps=len(steps),
                    confidence=payload.get("confidence"),
                )
            except Exception as exc:  # schema / enum error -> one repair attempt
                if verifier_retries > 0:
                    verifier_retries -= 1
                    messages.append({"role": "assistant", "content": raw})
                    messages.append(
                        {"role": "user", "content":
                         f"Output schema error: {exc}. Emit a valid JSON object. "
                         "`primitive` must be one of the allowed primitive values (HS256->HMAC, "
                         "RS256->RSA, ES256->ECDSA); `usage` must be one of the allowed usage values."}
                    )
                    continue
                return _abstain_trace(
                    ticket=ticket, model=model, prompt_version=prompt_version, steps=steps,
                    reason=f"output schema error: {exc}", run_id=run_id, started_at=started_at,
                )

            # W3: deterministic policy guard (never reads labels).
            if result.passed and policies:
                ticket_dict = ticket if isinstance(ticket, dict) else ticket.model_dump()
                sample = {"trace": {"output": {
                    "primitive": getattr(output.primitive, "value", output.primitive),
                    "mode": getattr(output.mode, "value", output.mode),
                    "curve": getattr(output.curve, "value", output.curve),
                    "key_size": output.key_size,
                    "usage": getattr(output.usage, "value", output.usage),
                    "resolution": getattr(output.resolution, "value", output.resolution),
                    "tool_steps": output.tool_steps,
                    "evidence_quote": output.evidence_quote,
                }}, "ticket": ticket_dict}
                policy = first_matching_policy(policies, sample, cards_by_id(cards or []))
                if policy is not None:
                    guard_output = TraceOutput(
                        resolution=Resolution.ABSTAIN,
                        abstain_reason=f"policy_guard:{policy['artifact_id']}",
                        evidence_status=EvidenceStatus.NOT_CHECKED,
                        tool_steps=len(steps),
                    )
                    guard_verifier = VerifierResult(
                        status=EvidenceStatus.NOT_CHECKED,
                        checks=[],
                        checked_at=datetime.now(timezone.utc),
                        verifier_version=VERIFIER_VERSION,
                    )
                    return Trace(
                        run_id=run_id,
                        ticket_id=_get(ticket, "ticket_id"),
                        model=model.info,
                        prompt_version=prompt_version,
                        steps=steps,
                        output=guard_output,
                        verifier=guard_verifier,
                        outcome=Outcome.ABSTAIN,
                        cost=CostInfo(latency_ms=int((time.monotonic() - wall_start) * 1000)),
                        started_at=started_at,
                        finished_at=datetime.now(timezone.utc),
                    )

            return Trace(
                run_id=run_id,
                ticket_id=_get(ticket, "ticket_id"),
                model=model.info,
                prompt_version=prompt_version,
                steps=steps,
                output=output,
                verifier=_verifier_result(result),
                outcome=Outcome.SUCCESS if result.passed else Outcome.FAIL,
                cost=CostInfo(latency_ms=int((time.monotonic() - wall_start) * 1000)),
                started_at=started_at,
                finished_at=datetime.now(timezone.utc),
            )

        messages.append({"role": "assistant", "content": raw})
        messages.append(
            {"role": "user", "content": "Unknown action. Use action=tool or action=final."}
        )

    return _abstain_trace(
        ticket=ticket, model=model, prompt_version=prompt_version, steps=steps,
        reason="turn budget exhausted", run_id=run_id, started_at=started_at,
    )


def save_trace(trace: Trace, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(trace.model_dump(mode="json"), ensure_ascii=False) + "\n")
