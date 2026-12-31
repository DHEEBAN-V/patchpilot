"""Agent 3 — Sandbox Verifier.

Deterministically verifies patched Python code inside a temporary directory:
1. Syntax validation (`ast.parse`)
2. Bytecode compilation (`py_compile`)
3. Static security & secret rescan (`scan_security_and_bugs`)
4. Optional unit test / assertion execution via `subprocess.run` (5s timeout)
"""

from __future__ import annotations

import tempfile
import time
from typing import Any

from agents.state import VerificationCheck, VerificationResult
from agents.tools import (
    check_syntax_ast,
    compile_check,
    has_blocking_security_issues,
    run_unit_tests_sandboxed,
    scan_security_and_bugs,
)


class VerifierAgent:
    """Runs deterministic multi-stage verification on candidate patches."""

    def __init__(self, test_timeout_s: float = 5.0) -> None:
        self.test_timeout_s = test_timeout_s

    def run(
        self,
        patched_code: str,
        test_code: str = "",
    ) -> tuple[VerificationResult, list[dict[str, Any]], float]:
        """Execute all verification stages and return (VerificationResult, tool_calls, latency_ms)."""
        start = time.perf_counter()
        checks: list[VerificationCheck] = []
        tool_calls: list[dict[str, Any]] = []
        stdout = ""
        stderr = ""

        # Stage 1: AST syntax check
        t0 = time.perf_counter()
        syntax = check_syntax_ast(patched_code)
        syntax_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        checks.append(
            VerificationCheck(
                name="AST Syntax Check",
                passed=syntax["valid"],
                stage="syntax",
                detail="Valid Python syntax." if syntax["valid"] else syntax["error"],
                duration_ms=syntax_ms,
            )
        )
        tool_calls.append(
            {
                "tool": "ast.parse",
                "status": "ok" if syntax["valid"] else "failed",
                "latency_ms": syntax_ms,
                "result": syntax,
            }
        )
        if not syntax["valid"]:
            total_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return (
                VerificationResult(
                    passed=False,
                    stage="syntax",
                    error_trace=syntax["error"],
                    duration_ms=total_ms,
                    checks=checks,
                ),
                tool_calls,
                total_ms,
            )

        # Stage 2: py_compile inside isolated temp directory
        t1 = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="patchpilot_compile_") as temp_dir:
            comp = compile_check(patched_code, temp_dir)
        comp_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        checks.append(
            VerificationCheck(
                name="Bytecode Compile (py_compile)",
                passed=comp["passed"],
                stage="compile",
                detail="Compiled cleanly to bytecode." if comp["passed"] else comp["error"],
                duration_ms=comp_ms,
            )
        )
        tool_calls.append(
            {
                "tool": "py_compile.compile",
                "status": "ok" if comp["passed"] else "failed",
                "latency_ms": comp_ms,
                "result": {"passed": comp["passed"], "error": comp["error"]},
            }
        )
        if not comp["passed"]:
            total_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return (
                VerificationResult(
                    passed=False,
                    stage="compile",
                    error_trace=comp["error"],
                    duration_ms=total_ms,
                    checks=checks,
                ),
                tool_calls,
                total_ms,
            )

        # Stage 3: Static security / secret rescan
        t2 = time.perf_counter()
        findings = scan_security_and_bugs(patched_code)
        blocking = has_blocking_security_issues(findings)
        sec_ms = round((time.perf_counter() - t2) * 1000.0, 2)
        if blocking:
            detail_lines = [
                f"Line {b['line']} [{b['severity'].upper()}] {b['type']}: {b['description']}"
                for b in blocking
            ]
            sec_error = "Security rescan failed — unresolved critical/blocking findings:\n" + "\n".join(detail_lines)
        else:
            detail = (
                "No blocking security vulnerabilities remain."
                if not findings
                else f"No blocking security issues remain ({len(findings)} advisory note(s))."
            )
            sec_error = ""

        checks.append(
            VerificationCheck(
                name="Security & Secret Rescan",
                passed=len(blocking) == 0,
                stage="security",
                detail=sec_error if blocking else detail,
                duration_ms=sec_ms,
            )
        )
        tool_calls.append(
            {
                "tool": "static_security_scanner",
                "status": "ok" if not blocking else "failed",
                "latency_ms": sec_ms,
                "result": {
                    "blocking_issues": len(blocking),
                    "total_findings": len(findings),
                    "blocking_details": blocking,
                },
            }
        )
        if blocking:
            total_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return (
                VerificationResult(
                    passed=False,
                    stage="security",
                    error_trace=sec_error,
                    duration_ms=total_ms,
                    checks=checks,
                ),
                tool_calls,
                total_ms,
            )

        # Stage 4: Optional sandboxed unit test execution
        if test_code.strip():
            test_res = run_unit_tests_sandboxed(
                patched_code,
                test_code,
                timeout_s=self.test_timeout_s,
            )
            stdout = test_res["stdout"]
            stderr = test_res["stderr"]
            test_ms = test_res["duration_ms"]
            checks.append(
                VerificationCheck(
                    name=f"Sandboxed Unit Tests ({self.test_timeout_s:.0f}s timeout)",
                    passed=test_res["passed"],
                    stage="tests",
                    detail="All provided unit tests passed." if test_res["passed"] else test_res["error_trace"],
                    duration_ms=test_ms,
                )
            )
            tool_calls.append(
                {
                    "tool": "subprocess.run (isolated sandbox)",
                    "status": "ok" if test_res["passed"] else "failed",
                    "latency_ms": test_ms,
                    "result": {
                        "returncode": test_res["returncode"],
                        "timed_out": test_res["timed_out"],
                        "stdout": stdout,
                        "stderr": stderr,
                    },
                }
            )
            if not test_res["passed"]:
                total_ms = round((time.perf_counter() - start) * 1000.0, 2)
                return (
                    VerificationResult(
                        passed=False,
                        stage="tests",
                        error_trace=test_res["error_trace"],
                        stdout=stdout,
                        stderr=stderr,
                        duration_ms=total_ms,
                        checks=checks,
                    ),
                    tool_calls,
                    total_ms,
                )
        else:
            checks.append(
                VerificationCheck(
                    name="Sandboxed Unit Tests",
                    passed=True,
                    stage="tests",
                    detail="Skipped (no unit tests provided).",
                    duration_ms=0.0,
                )
            )

        total_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return (
            VerificationResult(
                passed=True,
                stage="passed",
                error_trace="",
                stdout=stdout,
                stderr=stderr,
                duration_ms=total_ms,
                checks=checks,
            ),
            tool_calls,
            total_ms,
        )
