"""Trace: the full record of one Agent run on one ticket.

One JSONL line per Trace. Every step must be replayable: tool, args,
observation, and (when applicable) the evidence location it relied on.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .enums import (
    EvidenceStatus,
    Outcome,
    Primitive,
    Resolution,
    ToolName,
    UsageContext,
)


class EvidenceRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str = Field(min_length=1, description="POSIX path relative to repo root")
    line: int = Field(ge=1)
    quote: Optional[str] = Field(default=None, description="Exact source text used as evidence")


class ModelInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    hash: str = Field(min_length=1, description="e.g. sha256:...")
    quant: str = Field(min_length=1, description="e.g. fp16, awq-int4, gguf-q4_k_m")
    backend: str = Field(min_length=1, description="e.g. vllm, ollama")
    backend_version: str = Field(min_length=1)


class TraceStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1)
    tool: ToolName
    args: dict[str, Any] = Field(default_factory=dict)
    observation: str
    evidence: Optional[EvidenceRef] = None
    latency_ms: Optional[int] = Field(default=None, ge=0)


class TraceOutput(BaseModel):
    """What the Agent claims. May be Resolved, Unresolved, or Abstain."""

    model_config = ConfigDict(extra="forbid")

    primitive: Optional[Primitive] = None
    mode: Optional[str] = None
    key_size: Optional[int] = Field(default=None, ge=1)
    curve: Optional[str] = None
    usage: Optional[UsageContext] = None
    resolution: Resolution = Resolution.UNRESOLVED
    evidence_file_line: Optional[str] = Field(
        default=None, description="e.g. 'config/prod.yaml:14' or 'src/x.py:57-58'"
    )
    evidence_quote: Optional[str] = None
    evidence_status: EvidenceStatus = EvidenceStatus.NOT_CHECKED
    abstain_reason: Optional[str] = None
    tool_steps: int = Field(default=0, ge=0)
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _evidence_requirements(self) -> "TraceOutput":
        if self.resolution == Resolution.RESOLVED:
            if not self.evidence_file_line or not self.evidence_quote:
                raise ValueError(
                    "Resolved outputs require both evidence_file_line and evidence_quote"
                )
        if self.resolution in (Resolution.ABSTAIN, Resolution.FAILED_EVIDENCE):
            if not self.abstain_reason:
                raise ValueError(
                    f"{self.resolution.value} outputs require abstain_reason"
                )
        return self


class VerifierCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    passed: bool
    detail: str


class VerifierResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: EvidenceStatus
    checks: list[VerifierCheck] = Field(default_factory=list)
    checked_at: datetime
    verifier_version: str = Field(min_length=1)


class CostInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    latency_ms: int = Field(default=0, ge=0)
    gpu_seconds: Optional[float] = Field(default=None, ge=0)


class Trace(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1)
    ticket_id: str = Field(pattern=r"^T-\d{4}-\d{6}$")
    model: ModelInfo
    prompt_version: str = Field(min_length=1)
    steps: list[TraceStep] = Field(min_length=0)
    output: TraceOutput
    verifier: VerifierResult
    label_ref: Optional[str] = Field(default=None, pattern=r"^L-\d{6}$")
    outcome: Outcome
    cost: CostInfo = Field(default_factory=CostInfo)
    started_at: datetime
    finished_at: datetime
    run_manifest_id: Optional[str] = None

    @model_validator(mode="after")
    def _consistency(self) -> "Trace":
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must be >= started_at")
        if self.steps:
            expected = list(range(1, len(self.steps) + 1))
            actual = [s.step for s in self.steps]
            if actual != expected:
                raise ValueError(f"steps must be numbered 1..N in order, got {actual}")
        if self.verifier.status == EvidenceStatus.PASSED:
            if self.output.evidence_status != EvidenceStatus.PASSED:
                raise ValueError(
                    "verifier.status=passed but output.evidence_status is not passed"
                )
        if self.outcome == Outcome.SUCCESS and self.output.resolution != Resolution.RESOLVED:
            raise ValueError("outcome=success requires output.resolution=Resolved")
        return self
