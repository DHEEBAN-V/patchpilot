"""Shared state, report, and execution trace schemas for PatchPilot agents."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low", "none"]
AgentStatus = Literal["ok", "warning", "failed", "retry"]


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AuditIssue(BaseModel):
    """A single security, syntax, or logic issue identified in Python code."""

    line: int = Field(default=0, ge=0, description="1-indexed line number (0 if file-level).")
    type: str = Field(default="logic_bug", description="Short category label for the issue.")
    severity: SeverityLevel = Field(default="medium")
    description: str = Field(default="")
    fix_strategy: str = Field(default="")
    source: Literal["static", "llm", "both"] = Field(default="static")


class AuditReport(BaseModel):
    """Structured output returned by Agent 1 (Security & Bug Auditor)."""

    severity: SeverityLevel = Field(default="none")
    issues: list[AuditIssue] = Field(default_factory=list)
    summary: str = Field(default="")
    syntax_valid: bool = Field(default=True)
    syntax_error: str = Field(default="")
    static_findings_count: int = Field(default=0)
    used_llm: bool = Field(default=False)

    def to_public_dict(self) -> dict[str, Any]:
        """Return the concise JSON schema required by the PatchPilot contract."""
        return {
            "severity": self.severity,
            "issues": [
                {
                    "line": issue.line,
                    "type": issue.type,
                    "description": issue.description,
                    "fix_strategy": issue.fix_strategy,
                }
                for issue in self.issues
            ],
            "summary": self.summary,
        }


class PatchResult(BaseModel):
    """Structured output returned by Agent 2 (Patch Generator)."""

    patched_code: str = Field(default="")
    explanation: str = Field(default="")
    changes_summary: list[str] = Field(default_factory=list)
    attempt: int = Field(default=0, ge=0, description="0 for initial patch, >=1 for retries.")
    diff: str = Field(default="")
    used_llm: bool = Field(default=False)
    based_on_error: str = Field(default="")


class VerificationCheck(BaseModel):
    """Outcome of a single deterministic verification check."""

    name: str
    passed: bool
    stage: str
    detail: str = ""
    duration_ms: float = 0.0


class VerificationResult(BaseModel):
    """Structured output returned by Agent 3 (Sandbox Verifier)."""

    passed: bool = Field(default=False)
    stage: str = Field(default="syntax")
    error_trace: str = Field(default="")
    stdout: str = Field(default="")
    stderr: str = Field(default="")
    duration_ms: float = Field(default=0.0)
    checks: list[VerificationCheck] = Field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        """Return the concise JSON schema required by the PatchPilot contract."""
        return {
            "passed": self.passed,
            "stage": self.stage,
            "error_trace": self.error_trace,
        }


class TraceStep(BaseModel):
    """Observability record for a single agent action or retry transition."""

    step_number: int
    agent: str
    action: str
    status: AgentStatus = "ok"
    timestamp: str = Field(default_factory=utc_now_iso)
    latency_ms: float = 0.0
    inputs_summary: str = ""
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    output_summary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class PipelineState(BaseModel):
    """Explicit state object passed across Orchestrator, Auditor, Patcher, and Verifier."""

    run_id: str = Field(default_factory=lambda: uuid4().hex[:8])
    label: str = Field(default="Custom Snippet")
    original_code: str
    test_code: str = ""
    mode: Literal["live", "mock"] = "mock"
    model_name: str = "gemini-2.5-flash"
    max_retries: int = Field(default=2, ge=1, le=3)

    audit_report: AuditReport | None = None
    patch_history: list[PatchResult] = Field(default_factory=list)
    current_patch: PatchResult | None = None
    verification_history: list[VerificationResult] = Field(default_factory=list)
    final_verification: VerificationResult | None = None
    execution_trace: list[TraceStep] = Field(default_factory=list)

    retries_used: int = 0
    overall_status: Literal["Pending", "Patched & Verified", "Failed"] = "Pending"
    total_latency_ms: float = 0.0
    started_at: str = Field(default_factory=utc_now_iso)
    completed_at: str = ""
    fallback_reason: str = ""

    def add_trace_step(
        self,
        *,
        agent: str,
        action: str,
        status: AgentStatus = "ok",
        latency_ms: float = 0.0,
        inputs_summary: str = "",
        tool_calls: list[dict[str, Any]] | None = None,
        output_summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> TraceStep:
        """Append a numbered trace step and return it."""
        step = TraceStep(
            step_number=len(self.execution_trace) + 1,
            agent=agent,
            action=action,
            status=status,
            timestamp=utc_now_iso(),
            latency_ms=round(latency_ms, 2),
            inputs_summary=inputs_summary,
            tool_calls=tool_calls or [],
            output_summary=output_summary,
            details=details or {},
        )
        self.execution_trace.append(step)
        return step

    @property
    def final_code(self) -> str:
        """Return the latest patched code, or original code if no patch exists."""
        if self.current_patch and self.current_patch.patched_code:
            return self.current_patch.patched_code
        return self.original_code

    @property
    def final_diff(self) -> str:
        """Return the unified diff of the latest patch against the original code."""
        return self.current_patch.diff if self.current_patch else ""
