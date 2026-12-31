"""PatchPilot Orchestrator — manages the Auditor -> Patcher -> Verifier self-healing loop."""

from __future__ import annotations

import os
import time
from typing import Callable

from agents.auditor import AuditorAgent
from agents.patcher import PatcherAgent
from agents.state import PipelineState, TraceStep, utc_now_iso
from agents.tools import get_gemini_client
from agents.verifier import VerifierAgent

StepCallback = Callable[[TraceStep], None]


class PatchPilotOrchestrator:
    """Coordinates the multi-agent audit, patch, verify, and self-healing retry loop."""

    def __init__(
        self,
        api_key: str | None = None,
        model_name: str = "gemini-2.5-flash",
        test_timeout_s: float = 5.0,
    ) -> None:
        resolved_key = (api_key or "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
        self.client, self.fallback_reason = get_gemini_client(resolved_key)
        self.mode: str = "live" if self.client is not None else "mock"
        self.model_name = model_name
        self.test_timeout_s = test_timeout_s

        self.auditor = AuditorAgent(client=self.client, model_name=model_name)
        self.patcher = PatcherAgent(client=self.client, model_name=model_name)
        self.verifier = VerifierAgent(test_timeout_s=test_timeout_s)

    def run(
        self,
        code: str,
        *,
        test_code: str = "",
        max_retries: int = 2,
        label: str = "Custom Snippet",
        on_step: StepCallback | None = None,
    ) -> PipelineState:
        """Execute the full autonomous loop and return the populated PipelineState."""
        pipeline_start = time.perf_counter()
        bounded_retries = max(1, min(3, int(max_retries)))

        state = PipelineState(
            label=label,
            original_code=code,
            test_code=test_code,
            mode=self.mode,  # type: ignore[arg-type]
            model_name=self.model_name,
            max_retries=bounded_retries,
            fallback_reason=self.fallback_reason,
        )

        def emit_step(**kwargs) -> TraceStep:
            step = state.add_trace_step(**kwargs)
            if on_step is not None:
                on_step(step)
            return step

        # ── 1. Agent 1: Security & Bug Auditor ─────────────────────────────
        audit_report, audit_tools, audit_ms, audit_note = self.auditor.run(code, test_code=test_code)
        state.audit_report = audit_report
        emit_step(
            agent="Auditor",
            action="Static Analysis + Security & Bug Audit",
            status="warning" if audit_report.issues else "ok",
            latency_ms=audit_ms,
            inputs_summary=f"{len(code.splitlines())} lines of Python code"
            + (" + unit tests" if test_code.strip() else ""),
            tool_calls=audit_tools,
            output_summary=f"Severity: {audit_report.severity.upper()} | {len(audit_report.issues)} issue(s) found",
            details={
                "note": audit_note,
                "report": audit_report.to_public_dict(),
                "used_llm": audit_report.used_llm,
            },
        )

        # ── 2. Self-Healing Loop: Patcher -> Verifier ─────────────────────
        previous_code = ""
        error_trace = ""
        max_total_attempts = 1 + bounded_retries  # Attempt 0 (initial) + up to max_retries retries

        for attempt in range(max_total_attempts):
            is_retry = attempt > 0
            if is_retry:
                state.retries_used = attempt
                emit_step(
                    agent="Orchestrator",
                    action=f"Self-Healing Retry #{attempt} Triggered",
                    status="retry",
                    latency_ms=0.0,
                    inputs_summary=f"Feeding Verifier error_trace (stage: {state.final_verification.stage if state.final_verification else 'unknown'}) back to Patcher.",
                    output_summary=f"Initiating patch attempt {attempt + 1} of {max_total_attempts}.",
                    details={"error_trace": error_trace},
                )

            # Agent 2: Patch Generator
            patch_res, patch_tools, patch_ms, patch_note = self.patcher.run(
                code,
                audit_report,
                attempt=attempt,
                previous_code=previous_code,
                error_trace=error_trace,
                test_code=test_code,
            )
            state.patch_history.append(patch_res)
            state.current_patch = patch_res

            emit_step(
                agent="Patcher",
                action="Generate Initial Patch" if not is_retry else f"Regenerate Patch (Retry #{attempt})",
                status="ok",
                latency_ms=patch_ms,
                inputs_summary=(
                    f"Original code + {len(audit_report.issues)} audit issue(s)"
                    + (f" + Verifier error_trace" if error_trace else "")
                ),
                tool_calls=patch_tools,
                output_summary=patch_res.explanation,
                details={
                    "note": patch_note,
                    "attempt": attempt,
                    "changes_summary": patch_res.changes_summary,
                    "used_llm": patch_res.used_llm,
                },
            )

            # Agent 3: Sandbox Verifier
            ver_res, ver_tools, ver_ms = self.verifier.run(
                patch_res.patched_code,
                test_code=test_code,
            )
            state.verification_history.append(ver_res)
            state.final_verification = ver_res

            emit_step(
                agent="Verifier",
                action=f"Sandbox Verification (Attempt {attempt + 1})",
                status="ok" if ver_res.passed else "failed",
                latency_ms=ver_ms,
                inputs_summary=f"Patched code ({len(patch_res.patched_code.splitlines())} lines)"
                + (" + unit tests (5s timeout)" if test_code.strip() else ""),
                tool_calls=ver_tools,
                output_summary=(
                    "PASSED — syntax, compile, security rescan, and tests succeeded."
                    if ver_res.passed
                    else f"FAILED at stage `{ver_res.stage}` — {ver_res.error_trace.splitlines()[0][:140]}"
                ),
                details={
                    "verification": ver_res.to_public_dict(),
                    "checks": [c.model_dump() for c in ver_res.checks],
                    "stdout": ver_res.stdout,
                    "stderr": ver_res.stderr,
                },
            )

            if ver_res.passed:
                state.overall_status = "Patched & Verified"
                break

            # Prepare feedback for next retry
            previous_code = patch_res.patched_code
            error_trace = ver_res.error_trace
        else:
            state.overall_status = "Failed"

        state.total_latency_ms = round((time.perf_counter() - pipeline_start) * 1000.0, 2)
        state.completed_at = utc_now_iso()
        return state


def run_patchpilot(
    code: str,
    *,
    test_code: str = "",
    api_key: str | None = None,
    max_retries: int = 2,
    model_name: str = "gemini-2.5-flash",
    label: str = "Custom Snippet",
    on_step: StepCallback | None = None,
) -> PipelineState:
    """Convenience functional entry point for executing PatchPilot."""
    orchestrator = PatchPilotOrchestrator(api_key=api_key, model_name=model_name)
    return orchestrator.run(
        code,
        test_code=test_code,
        max_retries=max_retries,
        label=label,
        on_step=on_step,
    )
