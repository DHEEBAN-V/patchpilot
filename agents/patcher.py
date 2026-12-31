"""Agent 2 — Patch Generator.

Generates minimal, targeted, corrected Python code using the Auditor's report
and (on retries) the Verifier's error traceback. Supports live Gemini
`gemini-2.5-flash` generation plus a deterministic fallback/mock patcher.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from agents.state import AuditReport, PatchResult
from agents.tools import extract_code_block, extract_json_safely, generate_unified_diff

_PATCHER_SYSTEM_PROMPT = """You are PatchPilot's Patch Generator Agent (Agent 2).
Produce a minimal, targeted, production-safe fix for the provided Python code.

Rules:
1. Preserve public function names, signatures, and intended behavior unless fixing a confirmed bug.
2. Remove ALL hardcoded secrets/API keys and load them via `os.environ.get("...")` (add `import os` if needed).
3. Replace `eval()`/`exec()` with safe alternatives (e.g., `ast.literal_eval()`), replace `os.system()` / `shell=True` safely.
4. Convert SQL string concatenation/f-strings into parameterized queries (`?` placeholders with a tuple parameter).
5. Replace bare `except:` with specific exceptions or `except Exception as exc:`.
6. Fix syntax errors, division-by-zero risks, off-by-one errors, and inverted logic conditions.
7. If a Verifier error_trace is provided from a previous failed attempt, directly fix the root cause shown in the trace.

Return ONLY valid JSON matching this exact schema:
{
  "patched_code": "<full corrected Python source code>",
  "explanation": "<brief 1-3 sentence explanation of the changes>",
  "changes_summary": ["<short bullet 1>", "<short bullet 2>"]
}
"""


def _ensure_import(code: str, module_name: str) -> str:
    """Add `import <module_name>` cleanly at the top if not already imported."""
    if re.search(rf"""(?m)^\s*(?:import\s+{re.escape(module_name)}\b|from\s+{re.escape(module_name)}\s+import\b)""", code):
        return code
    lines = code.splitlines()
    insert_at = 0
    # Preserve module docstring or leading comments
    if lines and lines[0].startswith(('"""', "'''")):
        quote = lines[0][:3]
        if lines[0].count(quote) >= 2:
            insert_at = 1
        else:
            for i in range(1, len(lines)):
                if quote in lines[i]:
                    insert_at = i + 1
                    break
    while insert_at < len(lines) and (lines[insert_at].startswith("#") or lines[insert_at].startswith("from __future__")):
        insert_at += 1
    lines.insert(insert_at, f"import {module_name}")
    return "\n".join(lines)


def _deterministic_patch(
    original_code: str,
    audit_report: AuditReport,
    error_trace: str = "",
) -> tuple[str, str, list[str]]:
    """Apply safe, deterministic regex/AST-inspired patches in Fallback/Mock mode."""
    code = original_code.replace("\r\n", "\n")
    changes: list[str] = []

    # 1. Fix common missing colons & unclosed parentheses on function/control headers
    fixed_lines: list[str] = []
    for line in code.splitlines():
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]

        # Balance an unclosed parenthesis on simple single-line def/return/print/call statements
        if not stripped.startswith("#") and stripped.count("(") > stripped.count(")"):
            missing = stripped.count("(") - stripped.count(")")
            # Avoid breaking obvious multi-line collections ending with comma/open paren
            if not stripped.endswith((",", "(")) and not stripped.endswith("\\"):
                if re.match(r"""^(?:def|if|elif|while|for)\b""", stripped) and not stripped.endswith(":"):
                    line = f"{line}{')' * missing}:"
                    changes.append(f"Closed missing parenthesis and colon in `{stripped[:40]}...`")
                else:
                    line = f"{line}{')' * missing}"
                    changes.append(f"Balanced {missing} unclosed parenthesis/parentheses on `{stripped[:40]}`")
                stripped = line.strip()

        # Add missing colon on compound statement headers
        if (
            not stripped.startswith("#")
            and re.match(r"""^(?:def|class|if|elif|for|while|with|try|except|finally|else)\b""", stripped)
            and not stripped.endswith((":", ",", "[", "{", "(", "\\"))
            and stripped.count("(") == stripped.count(")")
        ):
            line = f"{indent}{stripped}:"
            changes.append(f"Added missing colon `:` on `{stripped}`")

        # 2. Replace bare except: with specific/safe exception handler
        if re.match(r"""^\s*except\s*:""", line):
            line = re.sub(r"""except\s*:""", "except (ValueError, TypeError) as exc:", line)
            changes.append("Replaced bare `except:` with explicit `except (ValueError, TypeError) as exc:`")

        # 3. Replace hardcoded API keys / secrets / passwords with os.environ.get(...)
        secret_assign = re.match(
            r"""^(\s*)([A-Za-z_]*(?:api_?key|secret|token|password|passwd|auth_key|private_key)[A-Za-z_]*)\s*=\s*(?:[rfbRFB]?["'])([^"'\n]{6,})(?:["'])(.*)$""",
            line,
            flags=re.IGNORECASE,
        )
        if secret_assign and "os.environ" not in line and "os.getenv" not in line:
            ind, var_name, literal_val, trailing = secret_assign.groups()
            low_val = literal_val.lower()
            if not any(p in low_val for p in ("your_", "example", "placeholder", "changeme")):
                env_name = var_name.upper()
                line = f'{ind}{var_name} = os.environ.get("{env_name}", ""){trailing}'
                changes.append(f"Moved hardcoded `{var_name}` secret to `os.environ.get(\"{env_name}\", \"\")`")

        fixed_lines.append(line)

    code = "\n".join(fixed_lines)

    if "os.environ.get(" in code:
        code = _ensure_import(code, "os")

    # 4. Replace eval(...) with ast.literal_eval(...)
    if re.search(r"""(?<!\.)\beval\s*\(""", code):
        code = re.sub(r"""(?<!\.)\beval\s*\(""", "ast.literal_eval(", code)
        code = _ensure_import(code, "ast")
        changes.append("Replaced unsafe `eval()` with `ast.literal_eval()`.")

    # 5. Replace SQL concatenation / f-strings with parameterized queries
    # Case A: query = "SELECT ... '" + var + "'" followed by cursor.execute(query)
    sql_concat_assign = re.search(
        r"""(?m)^([ \t]*)(\w+)\s*=\s*(?P<q>["'])(SELECT|INSERT|UPDATE|DELETE)((?:(?!(?P=q)).)*?)(?P=q)\s*\+\s*(?:str\s*\(\s*(\w+)\s*\)|(\w+))(?:\s*\+\s*(?P<q2>["'])((?:(?!(?P=q2)).)*)(?P=q2))?\s*$""",
        code,
        flags=re.IGNORECASE,
    )
    if sql_concat_assign:
        ind = sql_concat_assign.group(1)
        qvar = sql_concat_assign.group(2)
        verb = sql_concat_assign.group(4)
        body = sql_concat_assign.group(5)
        param_var = sql_concat_assign.group(6) or sql_concat_assign.group(7)
        tail = sql_concat_assign.group(9) or ""
        # Strip wrapping SQL quotes around the concatenated placeholder (e.g. "customer = '" + var + "'")
        if body.endswith("'") and tail.startswith("'"):
            body = body[:-1]
            tail = tail[1:]
        elif body.endswith('"') and tail.startswith('"'):
            body = body[:-1]
            tail = tail[1:]
        new_query = f'{ind}{qvar} = "{verb}{body}?{tail}"'
        code = code[: sql_concat_assign.start()] + new_query + code[sql_concat_assign.end() :]
        exec_pat = re.compile(rf"""(\.execute\s*\(\s*){re.escape(qvar)}(\s*\))""")
        code, replaced = exec_pat.subn(rf"\1{qvar}, ({param_var},)\2", code)
        if replaced:
            changes.append(f"Parameterized SQL query `{qvar}` using `?` placeholder and tuple `({param_var},)`.")
        else:
            changes.append(f"Converted SQL string concatenation in `{qvar}` to `?` placeholder.")

    # Case B: f-string SQL directly inside execute(f"SELECT ... '{var}' ...") or query = f"..."
    fstring_sql_exec = re.search(
        r"""(\.execute\s*\(\s*)f(["'])(.*?)\2(\s*\))""",
        code,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if fstring_sql_exec:
        prefix, quote, inner, suffix = fstring_sql_exec.groups()
        if re.search(r"""\b(?:SELECT|INSERT|UPDATE|DELETE)\b""", inner, flags=re.IGNORECASE):
            params = re.findall(r"""\{([^}]+)\}""", inner)
            if params:
                sanitized = re.sub(r"""['"]?\{[^}]+\}['"]?""", "?", inner)
                param_tuple = f"({', '.join(p.strip() for p in params)},)"
                code = (
                    code[: fstring_sql_exec.start()]
                    + f"{prefix}{quote}{sanitized}{quote}, {param_tuple}{suffix}"
                    + code[fstring_sql_exec.end() :]
                )
                changes.append(f"Parameterized f-string SQL `execute()` call with `?` placeholders.")

    # Case C: query = f"SELECT ... '{var}'" followed by execute(query)
    fstring_sql_assign = re.search(
        r"""(?m)^(\s*)(\w+)\s*=\s*f(["'])(.*?\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?)\3\s*$""",
        code,
        flags=re.IGNORECASE,
    )
    if fstring_sql_assign:
        ind, qvar, quote, inner = fstring_sql_assign.groups()
        params = re.findall(r"""\{([^}]+)\}""", inner)
        if params:
            sanitized = re.sub(r"""['"]?\{[^}]+\}['"]?""", "?", inner)
            param_tuple = f"({', '.join(p.strip() for p in params)},)"
            new_assign = f"{ind}{qvar} = {quote}{sanitized}{quote}"
            code = code[: fstring_sql_assign.start()] + new_assign + code[fstring_sql_assign.end() :]
            code = re.sub(
                rf"""(\.execute\s*\(\s*){re.escape(qvar)}(\s*\))""",
                rf"\1{qvar}, {param_tuple}\2",
                code,
            )
            changes.append(f"Parameterized f-string SQL variable `{qvar}` using `?` placeholders.")

    # Fix classic inverted status check if present in SQL demo
    if re.search(r"""status\s*!=\s*['"]active['"]""", code, flags=re.IGNORECASE):
        code = re.sub(r"""status\s*!=\s*(['"])active\1""", r"status = \1active\1", code, flags=re.IGNORECASE)
        changes.append("Fixed inverted SQL logic filter from `status != 'active'` to `status = 'active'`.")

    # 6. Fix unguarded `return sum(x) / len(x)` division-by-zero bug
    def _guard_div_len(match: re.Match[str]) -> str:
        ind, expr_lhs, seq_var = match.groups()
        changes.append(f"Added empty-collection guard before dividing by `len({seq_var})` to prevent ZeroDivisionError.")
        return (
            f"{ind}if not {seq_var}:\n"
            f"{ind}    return 0.0\n"
            f"{ind}return {expr_lhs} / len({seq_var})"
        )

    code = re.sub(
        r"""(?m)^([ \t]+)return\s+(.+?)\s*/\s*len\s*\(\s*([A-Za-z_]\w*)\s*\)\s*$""",
        _guard_div_len,
        code,
    )

    # Also guard generic `avg = total / len(seq)` or `return a / b` when ZeroDivisionError occurred on retry
    if "ZeroDivisionError" in error_trace:
        div_ret = re.search(r"""(?m)^([ \t]+)return\s+([A-Za-z_]\w*)\s*/\s*([A-Za-z_]\w*)\s*$""", code)
        if div_ret:
            ind, num, den = div_ret.groups()
            replacement = (
                f"{ind}if {den} == 0:\n"
                f"{ind}    return 0.0\n"
                f"{ind}return {num} / {den}"
            )
            code = code[: div_ret.start()] + replacement + code[div_ret.end() :]
            changes.append(f"Added zero-denominator guard for `{den}` based on Verifier ZeroDivisionError traceback.")

    # 7. Fix bare `except:` inside multiline strings or leftover retry issues
    if "except:" in code:
        code = re.sub(r"""(?m)^(\s*)except\s*:""", r"\1except Exception as exc:", code)
        changes.append("Replaced remaining bare `except:` clause with `except Exception as exc:`.")

    # 8. Fix off-by-one `range(len(x) + 1)`
    if re.search(r"""range\s*\(\s*len\s*\([^)]+\)\s*\+\s*1\s*\)""", code):
        code = re.sub(r"""range\s*\(\s*(len\s*\([^)]+\))\s*\+\s*1\s*\)""", r"range(\1)", code)
        changes.append("Fixed off-by-one loop bound `range(len(...) + 1)` -> `range(len(...))`.")

    if not code.endswith("\n"):
        code += "\n"

    if not changes:
        explanation = (
            "No automated mock-mode transformations were needed for the current findings; "
            "review the audit report or supply a GEMINI_API_KEY for deeper LLM refactoring."
        )
    else:
        explanation = (
            f"Applied {len(changes)} targeted deterministic patch(es) addressing "
            f"{len(audit_report.issues)} audited issue(s)."
        )
        if error_trace:
            explanation += " Incorporated feedback from the previous Verifier error traceback."

    return code, explanation, changes


class PatcherAgent:
    """Produces minimal, verified code patches with retry-loop traceback awareness."""

    def __init__(self, client: Any | None = None, model_name: str = "gemini-2.5-flash") -> None:
        self.client = client
        self.model_name = model_name

    def run(
        self,
        original_code: str,
        audit_report: AuditReport,
        *,
        attempt: int = 0,
        previous_code: str = "",
        error_trace: str = "",
        test_code: str = "",
    ) -> tuple[PatchResult, list[dict[str, Any]], float, str]:
        """Execute Agent 2 and return (PatchResult, tool_calls, latency_ms, note)."""
        start = time.perf_counter()
        tool_calls: list[dict[str, Any]] = []
        note = ""
        used_llm = False
        patched_code = ""
        explanation = ""
        changes_summary: list[str] = []

        if self.client is not None:
            t_llm = time.perf_counter()
            prompt_parts = [
                "### Original Python Code",
                f"```python\n{original_code}\n```",
                "",
                "### Auditor Report (JSON)",
                f"```json\n{json.dumps(audit_report.to_public_dict(), indent=2)}\n```",
            ]
            if test_code.strip():
                prompt_parts.extend(
                    [
                        "",
                        "### Verification Tests (must pass)",
                        f"```python\n{test_code.strip()}\n```",
                    ]
                )
            if attempt > 0 and error_trace:
                prompt_parts.extend(
                    [
                        "",
                        f"### SELF-HEALING RETRY #{attempt}",
                        "The previous patch failed sandbox verification. Fix the exact cause below:",
                        f"#### Previous Patched Code\n```python\n{previous_code or original_code}\n```",
                        f"#### Verifier Error Traceback\n```\n{error_trace}\n```",
                    ]
                )

            try:
                from google.genai import types  # type: ignore import-not-found

                response = self.client.models.generate_content(
                    model=self.model_name,
                    contents="\n".join(prompt_parts),
                    config=types.GenerateContentConfig(
                        system_instruction=_PATCHER_SYSTEM_PROMPT,
                        temperature=0.15 if attempt == 0 else 0.25,
                        response_mime_type="application/json",
                    ),
                )
                raw_text = getattr(response, "text", "") or ""
                parsed = extract_json_safely(raw_text)
                llm_ms = round((time.perf_counter() - t_llm) * 1000.0, 2)

                if parsed and isinstance(parsed.get("patched_code"), str) and parsed["patched_code"].strip():
                    used_llm = True
                    patched_code = parsed["patched_code"]
                    if not patched_code.endswith("\n"):
                        patched_code += "\n"
                    explanation = str(parsed.get("explanation", "Applied targeted patch via Gemini.")).strip()
                    raw_changes = parsed.get("changes_summary", [])
                    if isinstance(raw_changes, list):
                        changes_summary = [str(c).strip() for c in raw_changes if str(c).strip()]
                    tool_calls.append(
                        {
                            "tool": f"gemini:{self.model_name}",
                            "status": "ok",
                            "latency_ms": llm_ms,
                            "result": {"attempt": attempt, "lines_out": len(patched_code.splitlines())},
                        }
                    )
                else:
                    # Try rescuing raw python code block if JSON wrapper was malformed
                    rescued_code = extract_code_block(raw_text)
                    if rescued_code and "def " in rescued_code or "\n" in rescued_code and not rescued_code.startswith("{"):
                        used_llm = True
                        patched_code = rescued_code if rescued_code.endswith("\n") else rescued_code + "\n"
                        explanation = "Generated patched code via Gemini (recovered from non-JSON formatted output)."
                        note = "Patcher output was not strict JSON; extracted Python code block safely."
                        tool_calls.append(
                            {
                                "tool": f"gemini:{self.model_name}",
                                "status": "warning",
                                "latency_ms": llm_ms,
                                "result": {"warning": note},
                            }
                        )
                    else:
                        note = "Gemini returned unusable patch JSON — fell back to deterministic patcher."
                        tool_calls.append(
                            {
                                "tool": f"gemini:{self.model_name}",
                                "status": "warning",
                                "latency_ms": llm_ms,
                                "result": {"warning": note},
                            }
                        )
            except Exception as exc:
                llm_ms = round((time.perf_counter() - t_llm) * 1000.0, 2)
                note = f"Gemini patch call failed ({exc}) — fell back to deterministic patcher."
                tool_calls.append(
                    {
                        "tool": f"gemini:{self.model_name}",
                        "status": "warning",
                        "latency_ms": llm_ms,
                        "result": {"error": str(exc)},
                    }
                )

        if not patched_code:
            t_fb = time.perf_counter()
            base_source = previous_code if (attempt > 0 and previous_code) else original_code
            patched_code, explanation, changes_summary = _deterministic_patch(
                base_source,
                audit_report,
                error_trace=error_trace,
            )
            tool_calls.append(
                {
                    "tool": "deterministic_patcher",
                    "status": "ok",
                    "latency_ms": round((time.perf_counter() - t_fb) * 1000.0, 2),
                    "result": {"changes_applied": len(changes_summary)},
                }
            )
            if not note and self.client is None:
                note = "Mock mode patch applied deterministically using AST/regex rules."

        # Compute unified diff
        t_diff = time.perf_counter()
        diff_text = generate_unified_diff(original_code, patched_code)
        tool_calls.append(
            {
                "tool": "difflib.unified_diff",
                "status": "ok",
                "latency_ms": round((time.perf_counter() - t_diff) * 1000.0, 2),
                "result": {"diff_lines": len(diff_text.splitlines())},
            }
        )

        result = PatchResult(
            patched_code=patched_code,
            explanation=explanation,
            changes_summary=changes_summary,
            attempt=attempt,
            diff=diff_text,
            used_llm=used_llm,
            based_on_error=error_trace,
        )
        latency_ms = (time.perf_counter() - start) * 1000.0
        return result, tool_calls, round(latency_ms, 2), note
