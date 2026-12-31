"""Agent 1 — Security & Bug Auditor.

Runs deterministic AST and regex static analysis tools first, then enriches
the findings with a Gemini `gemini-2.5-flash` audit (with graceful fallback
to deterministic mock analysis when no API key is available or JSON is malformed).
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from agents.state import AuditIssue, AuditReport, SeverityLevel
from agents.tools import (
    SEVERITY_RANK,
    check_syntax_ast,
    extract_json_safely,
    max_severity,
    scan_security_and_bugs,
)

_VALID_SEVERITIES = {"critical", "high", "medium", "low", "none"}

_AUDITOR_SYSTEM_PROMPT = """You are PatchPilot's Security & Bug Auditor Agent (Agent 1).
Analyze the provided Python code alongside the deterministic static-analysis findings.
Identify ALL security vulnerabilities, syntax errors, runtime bugs (e.g. ZeroDivisionError, KeyError, AttributeError),
and subtle logic errors (e.g. inverted conditionals, off-by-one errors, incorrect return values).

Return ONLY valid JSON matching this exact schema:
{
  "severity": "critical" | "high" | "medium" | "low" | "none",
  "issues": [
    {
      "line": <int 1-indexed>,
      "type": "<snake_case_category>",
      "severity": "critical" | "high" | "medium" | "low",
      "description": "<concise explanation of the defect>",
      "fix_strategy": "<minimal targeted fix strategy>"
    }
  ],
  "summary": "<1-2 sentence executive audit summary>"
}
Do not include markdown commentary outside the JSON object.
"""


def _normalize_severity(value: Any, fallback: str = "medium") -> SeverityLevel:
    raw = str(value or fallback).strip().lower()
    if raw in _VALID_SEVERITIES:
        return raw  # type: ignore[return-value]
    return fallback  # type: ignore[return-value]


def _heuristic_logic_findings(code: str) -> list[dict[str, Any]]:
    """Detect common logic errors deterministically when running without an LLM."""
    extras: list[dict[str, Any]] = []
    lines = code.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        # Classic inverted status filter (e.g. status != 'active' inside get_active_orders)
        if re.search(r"""status\s*!=\s*['"]active['"]""", line):
            extras.append(
                {
                    "line": idx,
                    "type": "logic_error",
                    "severity": "high",
                    "description": "Inverted filter condition (`status != 'active'`) excludes active records instead of selecting them.",
                    "fix_strategy": "Change the comparison operator to `status = 'active'` (or parameterized `status = ?` with `'active'`).",
                    "source": "static",
                }
            )

        # Classic off-by-one check in range(len(x) + 1)
        if re.search(r"""range\s*\(\s*len\s*\([^)]+\)\s*\+\s*1\s*\)""", line):
            extras.append(
                {
                    "line": idx,
                    "type": "off_by_one",
                    "severity": "high",
                    "description": "Loop iterates up to `len(...) + 1`, risking an IndexError on the final iteration.",
                    "fix_strategy": "Use `range(len(...))` or iterate directly over the sequence.",
                    "source": "static",
                }
            )

        # Common missing colon on def/if/for/while/else/try/except
        if re.match(r"""^(?:def|class|if|elif|for|while|with|try|except|finally|else)\b.*[^:\s\\]$""", stripped):
            if "(" in stripped and ")" not in stripped:
                continue
            if not stripped.endswith((",", "[", "{", "(")):
                extras.append(
                    {
                        "line": idx,
                        "type": "syntax_error",
                        "severity": "critical",
                        "description": f"Missing colon `:` at end of compound statement `{stripped}`.",
                        "fix_strategy": "Append the missing `:` to close the statement header.",
                        "source": "static",
                    }
                )

    return extras


class AuditorAgent:
    """Combines deterministic AST/regex scanning with Gemini-powered code auditing."""

    def __init__(self, client: Any | None = None, model_name: str = "gemini-2.5-flash") -> None:
        self.client = client
        self.model_name = model_name

    def run(
        self,
        code: str,
        test_code: str = "",
    ) -> tuple[AuditReport, list[dict[str, Any]], float, str]:
        """Execute Agent 1 and return (AuditReport, tool_calls, latency_ms, note)."""
        start = time.perf_counter()
        tool_calls: list[dict[str, Any]] = []
        note = ""

        # Step 1: Deterministic AST syntax check
        t0 = time.perf_counter()
        syntax_res = check_syntax_ast(code)
        tool_calls.append(
            {
                "tool": "ast.parse",
                "status": "ok" if syntax_res["valid"] else "issue",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "result": syntax_res,
            }
        )

        # Step 2: Deterministic regex + AST security & bug scan
        t1 = time.perf_counter()
        static_findings = scan_security_and_bugs(code)
        tool_calls.append(
            {
                "tool": "static_security_scanner",
                "status": "ok" if not static_findings else "issue",
                "latency_ms": round((time.perf_counter() - t1) * 1000.0, 2),
                "result": {
                    "findings_count": len(static_findings),
                    "findings": static_findings,
                },
            }
        )

        # Merge AST SyntaxError into findings list
        merged: list[AuditIssue] = []
        seen: set[tuple[int, str]] = set()

        def add_issue(
            line: int,
            issue_type: str,
            severity: str,
            description: str,
            fix_strategy: str,
            source: str,
        ) -> None:
            norm_type = (issue_type or "code_issue").strip().lower().replace(" ", "_")
            key = (int(line or 0), norm_type)
            if key in seen:
                # Upgrade source to "both" if LLM confirms a static finding
                for existing in merged:
                    if existing.line == key[0] and existing.type == key[1]:
                        if existing.source != source:
                            existing.source = "both"
                        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
                            existing.severity = _normalize_severity(severity)
                        if len(description) > len(existing.description) and source == "llm":
                            existing.description = description
                        if fix_strategy and source == "llm":
                            existing.fix_strategy = fix_strategy
                return
            seen.add(key)
            merged.append(
                AuditIssue(
                    line=max(0, int(line or 0)),
                    type=norm_type,
                    severity=_normalize_severity(severity),
                    description=description.strip(),
                    fix_strategy=fix_strategy.strip(),
                    source=source,  # type: ignore[arg-type]
                )
            )

        if not syntax_res["valid"]:
            add_issue(
                syntax_res["line"],
                "syntax_error",
                "critical",
                syntax_res["error"],
                "Fix the Python syntax error (missing colon, unmatched delimiter, or invalid indentation).",
                "static",
            )

        for item in static_findings:
            add_issue(
                item["line"],
                item["type"],
                item["severity"],
                item["description"],
                item["fix_strategy"],
                "static",
            )

        # Step 3: Gemini LLM Audit (or fallback/mock enrichment)
        used_llm = False
        llm_summary = ""
        llm_severity = ""

        if self.client is not None:
            t_llm = time.perf_counter()
            numbered_code = "\n".join(f"{i:>3}: {line}" for i, line in enumerate(code.splitlines(), start=1))
            user_prompt = (
                "### Python Source Code (with line numbers)\n"
                f"```python\n{numbered_code}\n```\n\n"
                "### Deterministic Static Analysis Findings\n"
                f"```json\n{json.dumps(static_findings, indent=2)}\n```\n\n"
                f"### AST Syntax Valid: {syntax_res['valid']}\n"
                f"{syntax_res['error'] or 'No syntax error detected.'}\n"
            )
            if test_code.strip():
                user_prompt += f"\n### Provided Unit Tests (context)\n```python\n{test_code.strip()}\n```\n"

            try:
                from google.genai import types  # type: ignore import-not-found

                response = self.client.models.generate_content(
                    model=self.model_name,
                    contents=user_prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=_AUDITOR_SYSTEM_PROMPT,
                        temperature=0.1,
                        response_mime_type="application/json",
                    ),
                )
                raw_text = getattr(response, "text", "") or ""
                parsed = extract_json_safely(raw_text)
                llm_latency = round((time.perf_counter() - t_llm) * 1000.0, 2)

                if parsed:
                    used_llm = True
                    llm_severity = str(parsed.get("severity", "")).lower()
                    llm_summary = str(parsed.get("summary", "")).strip()
                    raw_issues = parsed.get("issues", [])
                    if isinstance(raw_issues, list):
                        for raw_issue in raw_issues:
                            if not isinstance(raw_issue, dict):
                                continue
                            add_issue(
                                int(raw_issue.get("line", 0) or 0),
                                str(raw_issue.get("type", "logic_bug")),
                                str(raw_issue.get("severity", "medium")),
                                str(raw_issue.get("description", "")),
                                str(raw_issue.get("fix_strategy", "")),
                                "llm",
                            )
                    tool_calls.append(
                        {
                            "tool": f"gemini:{self.model_name}",
                            "status": "ok",
                            "latency_ms": llm_latency,
                            "result": {"llm_issues_returned": len(raw_issues) if isinstance(raw_issues, list) else 0},
                        }
                    )
                else:
                    note = "LLM returned malformed JSON — safely fell back to deterministic static analysis findings."
                    tool_calls.append(
                        {
                            "tool": f"gemini:{self.model_name}",
                            "status": "warning",
                            "latency_ms": llm_latency,
                            "result": {"warning": note, "raw_preview": raw_text[:240]},
                        }
                    )
            except Exception as exc:
                llm_latency = round((time.perf_counter() - t_llm) * 1000.0, 2)
                note = f"Gemini audit call failed ({exc}) — gracefully fell back to deterministic static analysis."
                tool_calls.append(
                    {
                        "tool": f"gemini:{self.model_name}",
                        "status": "warning",
                        "latency_ms": llm_latency,
                        "result": {"error": str(exc)},
                    }
                )
        else:
            # Deterministic heuristic enrichment in Fallback/Mock mode
            for extra in _heuristic_logic_findings(code):
                add_issue(
                    extra["line"],
                    extra["type"],
                    extra["severity"],
                    extra["description"],
                    extra["fix_strategy"],
                    "static",
                )
            note = "Running in Fallback/Mock mode (no GEMINI_API_KEY) using deterministic AST + regex audit rules."

        merged.sort(key=lambda item: (item.line, -SEVERITY_RANK.get(item.severity, 0)))

        computed_sev = max_severity([i.severity for i in merged]) if merged else "none"
        if llm_severity in _VALID_SEVERITIES and SEVERITY_RANK.get(llm_severity, 0) > SEVERITY_RANK.get(computed_sev, 0):
            computed_sev = llm_severity

        if not llm_summary:
            if not merged:
                llm_summary = "No security vulnerabilities, syntax errors, or obvious logic defects were detected."
            else:
                type_counts: dict[str, int] = {}
                for issue in merged:
                    type_counts[issue.type] = type_counts.get(issue.type, 0) + 1
                breakdown = ", ".join(f"{cnt}× {name.replace('_', ' ')}" for name, cnt in type_counts.items())
                mode_tag = "LLM + static analysis" if used_llm else "deterministic static analysis"
                llm_summary = (
                    f"Detected {len(merged)} issue(s) via {mode_tag} "
                    f"(overall severity: {computed_sev.upper()}): {breakdown}."
                )

        report = AuditReport(
            severity=_normalize_severity(computed_sev, "none"),
            issues=merged,
            summary=llm_summary,
            syntax_valid=syntax_res["valid"],
            syntax_error=syntax_res["error"],
            static_findings_count=len(static_findings),
            used_llm=used_llm,
        )
        latency_ms = (time.perf_counter() - start) * 1000.0
        return report, tool_calls, round(latency_ms, 2), note
