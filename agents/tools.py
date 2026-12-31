"""Deterministic static analysis, diffing, JSON parsing, and sandbox runner tools."""

from __future__ import annotations

import ast
import difflib
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Issue types that MUST be resolved for the security rescan to pass.
BLOCKING_SECURITY_TYPES = {
    "hardcoded_secret",
    "code_injection",
    "sql_injection",
    "command_injection",
    "insecure_deserialization",
    "bare_except",
}

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "hardcoded_secret",
        "Potential hardcoded cloud/API key detected.",
        re.compile(
            r"""(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9\-_]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})"""
        ),
    ),
    (
        "hardcoded_secret",
        "Hardcoded secret, password, token, or API key assignment detected.",
        re.compile(
            r"""(?i)\b([A-Za-z_]*(?:api_?key|secret|token|password|passwd|auth_key|private_key)[A-Za-z_]*)\s*=\s*(?:[rfbRFB]?["'])([^"'\n]{6,})(?:["'])"""
        ),
    ),
]

_DANGEROUS_CALL_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "code_injection",
        "critical",
        "Use of eval() executes arbitrary Python code and enables code injection.",
        re.compile(r"""(?<!\.)\beval\s*\("""),
    ),
    (
        "code_injection",
        "critical",
        "Use of exec() executes arbitrary Python code and enables code injection.",
        re.compile(r"""(?<!\.)\bexec\s*\("""),
    ),
    (
        "command_injection",
        "critical",
        "Use of os.system() risks shell command injection.",
        re.compile(r"""\bos\.system\s*\("""),
    ),
    (
        "command_injection",
        "high",
        "subprocess call with shell=True enables shell injection attacks.",
        re.compile(r"""\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True"""),
    ),
    (
        "insecure_deserialization",
        "high",
        "pickle.loads()/load() can execute arbitrary code on untrusted input.",
        re.compile(r"""\bpickle\.(?:loads|load)\s*\("""),
    ),
]

_SQL_CONCAT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"""(?i)(?:"(?:[^"\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^"\\]|\\.)*"\s*\+|'(?:[^'\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^'\\]|\\.)*'\s*\+)"""
    ),
    re.compile(
        r"""(?i)\b(?:f"(?:[^"\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^"\\]|\\.)*\{[^}]+\}(?:[^"\\]|\\.)*"|f'(?:[^'\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^'\\]|\\.)*\{[^}]+\}(?:[^'\\]|\\.)*')"""
    ),
    re.compile(
        r"""(?i)(?:"(?:[^"\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^"\\]|\\.)*%(?:s|d|\([^)]+\)s)(?:[^"\\]|\\.)*"\s*%|'(?:[^'\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^'\\]|\\.)*%(?:s|d|\([^)]+\)s)(?:[^'\\]|\\.)*'\s*%)"""
    ),
    re.compile(
        r"""(?i)(?:"(?:[^"\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^"\\]|\\.)*\{[^}]*\}(?:[^"\\]|\\.)*"\s*\.format\s*\(|'(?:[^'\\]|\\.)*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b(?:[^'\\]|\\.)*\{[^}]*\}(?:[^'\\]|\\.)*'\s*\.format\s*\()"""
    ),
]

_BARE_EXCEPT_RE = re.compile(r"""^\s*except\s*:""")
_DIV_ZERO_HINT_RE = re.compile(r"""(?<![/])/(?![/=])\s*(?:len\s*\(|count\b|total\b|divisor\b|denom\b|n\b|0\b)""")

_PLACEHOLDER_SECRET_WORDS = (
    "your_",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "dummy",
    "redacted",
    "xxx",
    "***",
)


def max_severity(severities: list[str]) -> str:
    """Return the highest severity label from a collection."""
    if not severities:
        return "none"
    return max(severities, key=lambda s: SEVERITY_RANK.get(s.lower(), 0)).lower()


def check_syntax_ast(code: str) -> dict[str, Any]:
    """Validate Python syntax deterministically with ast.parse."""
    try:
        ast.parse(code)
        return {
            "valid": True,
            "error": "",
            "line": 0,
            "offset": 0,
            "text": "",
        }
    except SyntaxError as exc:
        line = int(exc.lineno or 0)
        offset = int(exc.offset or 0)
        msg = exc.msg or str(exc)
        bad_text = (exc.text or "").rstrip("\n")
        error_summary = f"SyntaxError on line {line}: {msg}"
        if bad_text:
            error_summary += f" -> `{bad_text}`"
        return {
            "valid": False,
            "error": error_summary,
            "line": line,
            "offset": offset,
            "text": bad_text,
        }


def compile_check(code: str, temp_dir: str | Path) -> dict[str, Any]:
    """Write code to a temp file and verify bytecode compilation via py_compile."""
    target = Path(temp_dir) / "candidate.py"
    target.write_text(code, encoding="utf-8")
    try:
        py_compile.compile(str(target), doraise=True)
        return {"passed": True, "error": "", "path": str(target)}
    except py_compile.PyCompileError as exc:
        return {"passed": False, "error": str(exc).strip(), "path": str(target)}


def _is_comment_line(line: str) -> bool:
    return line.lstrip().startswith("#")


def _is_safe_secret_value(value: str) -> bool:
    lowered = value.strip().lower()
    if any(token in lowered for token in _PLACEHOLDER_SECRET_WORDS):
        return True
    if lowered.startswith(("env:", "os.environ", "$")):
        return True
    return False


def scan_security_and_bugs(code: str) -> list[dict[str, Any]]:
    """Run deterministic regex + AST security and code-quality checks."""
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str]] = set()
    lines = code.splitlines()

    def add_finding(
        line: int,
        issue_type: str,
        severity: str,
        description: str,
        fix_strategy: str,
    ) -> None:
        key = (line, issue_type)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            {
                "line": line,
                "type": issue_type,
                "severity": severity,
                "description": description,
                "fix_strategy": fix_strategy,
                "source": "static",
            }
        )

    # 1. Line-by-line regex scan (works even when the file has SyntaxError).
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue

        # Hardcoded secrets & API keys
        for issue_type, desc, pattern in _SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if len(match.groups()) >= 2:
                var_name, literal_val = match.group(1), match.group(2)
                if _is_safe_secret_value(literal_val):
                    continue
                if "os.environ" in line or "os.getenv" in line:
                    continue
                add_finding(
                    idx,
                    issue_type,
                    "critical",
                    f"{desc} Variable `{var_name}` holds a literal secret.",
                    f"Load `{var_name}` from environment variables via `os.environ.get('{var_name.upper()}')` instead of hardcoding it.",
                )
            else:
                add_finding(
                    idx,
                    issue_type,
                    "critical",
                    desc,
                    "Remove the hardcoded key and load it securely via `os.environ.get(...)`.",
                )

        # Dangerous calls (eval/exec/os.system/shell=True/pickle)
        for issue_type, severity, desc, pattern in _DANGEROUS_CALL_PATTERNS:
            if pattern.search(line):
                strategy_map = {
                    "code_injection": "Replace `eval()`/`exec()` with safe parsing such as `ast.literal_eval()` or explicit logic.",
                    "command_injection": "Use `subprocess.run([...], shell=False, check=True)` with validated arguments.",
                    "insecure_deserialization": "Use a safe serialization format like `json.loads()` instead of `pickle`.",
                }
                add_finding(
                    idx,
                    issue_type,
                    severity,
                    desc,
                    strategy_map.get(issue_type, "Remove or sanitize the unsafe call."),
                )

        # SQL string concatenation / interpolation
        if any(p.search(line) for p in _SQL_CONCAT_PATTERNS):
            add_finding(
                idx,
                "sql_injection",
                "critical",
                "SQL query is constructed via string concatenation or interpolation, enabling SQL injection.",
                "Use parameterized queries with placeholders (`?` for sqlite3 or `%s` for psycopg2) and pass values as a tuple.",
            )

        # Bare except detection (catches even if syntax is broken)
        if _BARE_EXCEPT_RE.search(line):
            add_finding(
                idx,
                "bare_except",
                "medium",
                "Bare `except:` swallows all exceptions including KeyboardInterrupt and SystemExit.",
                "Catch specific exception types (e.g., `except ValueError as exc:` or `except Exception as exc:`).",
            )

        # Heuristic division-by-zero check
        if _DIV_ZERO_HINT_RE.search(line):
            prev_window = "\n".join(lines[max(0, idx - 4) : idx])
            if not re.search(r"""if\s+(?:not\s+|.*==\s*0|.*!=\s*0|len\s*\()""", prev_window):
                add_finding(
                    idx,
                    "division_by_zero",
                    "high",
                    "Potential ZeroDivisionError: division by dynamic length/count/denominator without an explicit guard.",
                    "Check whether the denominator is zero (or collection is empty) before dividing and return a safe value or raise ValueError.",
                )

    # 2. Deeper AST checks when code parses cleanly.
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return sorted(findings, key=lambda x: (x["line"], -SEVERITY_RANK.get(x["severity"], 0)))

    for node in ast.walk(tree):
        # Bare except (covers weird formatting / multiline edge cases)
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            add_finding(
                node.lineno,
                "bare_except",
                "medium",
                "Bare `except:` swallows SystemExit, KeyboardInterrupt, and unexpected errors.",
                "Catch explicit exceptions (e.g., `except (ValueError, TypeError) as exc:`).",
            )

        # Mutable default arguments
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add_finding(
                        node.lineno,
                        "mutable_default_arg",
                        "medium",
                        f"Function `{node.name}` uses a mutable default argument, causing state leaks across calls.",
                        "Default the parameter to `None` and initialize a new list/dict/set inside the function body.",
                    )

        # Multi-line SQL execute with f-string or BinOp Add
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"}:
            if node.args:
                first_arg = node.args[0]
                if isinstance(first_arg, (ast.BinOp, ast.JoinedStr)):
                    add_finding(
                        node.lineno,
                        "sql_injection",
                        "critical",
                        "Database `execute()` receives a dynamically concatenated/formatted SQL string.",
                        "Pass a static SQL template with `?` placeholders and a separate parameter tuple.",
                    )
                elif isinstance(first_arg, ast.Call) and isinstance(first_arg.func, ast.Attribute) and first_arg.func.attr == "format":
                    add_finding(
                        node.lineno,
                        "sql_injection",
                        "critical",
                        "Database `execute()` receives a `.format()` SQL string vulnerable to SQL injection.",
                        "Replace `.format()` with parameterized query placeholders and pass values separately.",
                    )

    return sorted(findings, key=lambda x: (x["line"], -SEVERITY_RANK.get(x["severity"], 0)))


def has_blocking_security_issues(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return findings that should fail the Verifier's security rescan stage."""
    return [
        f
        for f in findings
        if f["type"] in BLOCKING_SECURITY_TYPES
        and SEVERITY_RANK.get(f["severity"], 0) >= SEVERITY_RANK["medium"]
    ]


def run_unit_tests_sandboxed(
    patched_code: str,
    test_code: str,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Execute optional unit tests against patched code in an isolated temp directory."""
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="patchpilot_sandbox_") as temp_dir:
        temp_path = Path(temp_dir)
        solution_path = temp_path / "solution.py"
        runner_path = temp_path / "test_runner.py"

        solution_path.write_text(patched_code, encoding="utf-8")

        # Build a clean harness that exposes symbols from solution.py directly so users
        # can write simple `assert add(1, 2) == 3` snippets OR import `solution`.
        indented_test = "\n".join(test_code.splitlines())
        runner_source = (
            "import sys\n"
            f"sys.path.insert(0, {temp_dir!r})\n"
            "import solution\n"
            "from solution import *\n"
            "\n"
            "# --- User-provided verification tests ---\n"
            f"{indented_test}\n"
            "print('ALL_TESTS_PASSED')\n"
        )
        runner_path.write_text(runner_source, encoding="utf-8")

        # Strip secrets (including GEMINI_API_KEY) from the subprocess environment.
        safe_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() in {"PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "PATHEXT", "WINDIR"}
        }
        safe_env["PYTHONDONTWRITEBYTECODE"] = "1"
        safe_env["PYTHONUNBUFFERED"] = "1"

        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(runner_path)],
                cwd=temp_dir,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=safe_env,
                check=False,
            )
            duration_ms = (time.perf_counter() - start) * 1000.0
            passed = proc.returncode == 0
            error_trace = ""
            if not passed:
                error_trace = (proc.stderr or proc.stdout or f"Exited with return code {proc.returncode}").strip()
            return {
                "passed": passed,
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "error_trace": error_trace,
                "duration_ms": round(duration_ms, 2),
                "timed_out": False,
            }
        except subprocess.TimeoutExpired as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return {
                "passed": False,
                "returncode": -1,
                "stdout": out.strip(),
                "stderr": err.strip(),
                "error_trace": f"TimeoutError: Verification tests exceeded the {timeout_s:.0f}-second sandbox limit.",
                "duration_ms": round(duration_ms, 2),
                "timed_out": True,
            }
        except OSError as exc:
            duration_ms = (time.perf_counter() - start) * 1000.0
            return {
                "passed": False,
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
                "error_trace": f"SandboxExecutionError: {exc}",
                "duration_ms": round(duration_ms, 2),
                "timed_out": False,
            }


def generate_unified_diff(
    original_code: str,
    patched_code: str,
    fromfile: str = "original.py",
    tofile: str = "patched_code.py",
) -> str:
    """Create a unified diff string comparing original and patched Python code."""
    original_lines = original_code.splitlines(keepends=True)
    patched_lines = patched_code.splitlines(keepends=True)
    if original_lines and not original_lines[-1].endswith("\n"):
        original_lines[-1] += "\n"
    if patched_lines and not patched_lines[-1].endswith("\n"):
        patched_lines[-1] += "\n"
    diff_iter = difflib.unified_diff(
        original_lines,
        patched_lines,
        fromfile=fromfile,
        tofile=tofile,
        n=3,
    )
    return "".join(diff_iter)


def extract_json_safely(raw_text: str) -> dict[str, Any] | None:
    """Parse JSON from an LLM response, gracefully tolerating markdown fences and prose."""
    if not raw_text:
        return None

    text = raw_text.strip()

    # 1. Direct parse
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2. Extract from fenced ```json ... ``` or ``` ... ``` block
    fence_match = re.search(r"""```(?:json)?\s*(\{.*?\})\s*```""", text, flags=re.DOTALL | re.IGNORECASE)
    if fence_match:
        candidate = re.sub(r",\s*([}\]])", r"\1", fence_match.group(1))
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # 3. Balanced brace scan for the outermost JSON object
    start = text.find("{")
    if start != -1:
        depth = 0
        in_string = False
        escaped = False
        for i in range(start, len(text)):
            ch = text[i]
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_string:
                escaped = True
                continue
            if ch == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[start : i + 1]
                    candidate = re.sub(r",\s*([}\]])", r"\1", candidate)
                    try:
                        parsed = json.loads(candidate)
                        if isinstance(parsed, dict):
                            return parsed
                    except json.JSONDecodeError:
                        break
    return None


def extract_code_block(raw_text: str) -> str:
    """Extract Python source from a markdown code fence if present."""
    if not raw_text:
        return ""
    match = re.search(r"""```(?:python|py)?\s*\n(.*?)```""", raw_text, flags=re.DOTALL | re.IGNORECASE)
    if match:
        return match.group(1).strip("\n") + "\n"
    return raw_text.strip()


def get_gemini_client(api_key: str | None) -> tuple[Any | None, str]:
    """Instantiate the google-genai client when a valid key and SDK are available."""
    key = (api_key or "").strip()
    if not key or key.lower() in {"your_key_here", "your-api-key", "none"}:
        return None, "No GEMINI_API_KEY configured — running in deterministic Fallback/Mock mode."
    try:
        from google import genai  # type: ignore import-not-found
    except ImportError:
        return None, "google-genai package is not installed — running in deterministic Fallback/Mock mode."
    try:
        client = genai.Client(api_key=key)
        return client, ""
    except Exception as exc:
        return None, f"Could not initialize Gemini client ({exc}) — falling back to Mock mode."
