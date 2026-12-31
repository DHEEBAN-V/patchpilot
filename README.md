# 🛠️ PatchPilot

**Autonomous Code-Review, Bug-Triage & Self-Healing Patch Agent for Python**  
Built for the **Zyrelyx Global AI Hackathon** with Python 3.11+, Streamlit, Google Gemini (`gemini-2.5-flash`), and deterministic local verification tools.

---

## ✨ What PatchPilot Does

PatchPilot takes buggy or vulnerable Python code (plus optional unit tests) and autonomously executes a closed-loop **Audit → Patch → Verify → Self-Heal** workflow:

1. **Agent 1 — Security & Bug Auditor (`agents/auditor.py`)**: Runs deterministic static analysis (`ast.parse`, regex/AST secret & vulnerability scanning for hardcoded API keys, `eval`/`exec`, `os.system`, `shell=True`, `pickle`, bare `except:`, SQL string concatenation/f-strings, division-by-zero risks, and mutable defaults) before enriching findings with `gemini-2.5-flash`.
2. **Agent 2 — Patch Generator (`agents/patcher.py`)**: Produces a minimal, targeted, corrected version of the Python code plus an explanation and change summary—using both the Auditor's report and (on retries) the Verifier's `error_trace`.
3. **Agent 3 — Sandbox Verifier (`agents/verifier.py`)**: Deterministically verifies the candidate patch inside an isolated temporary directory:
   - `ast.parse` syntax validation
   - `py_compile` bytecode compilation
   - Static security & secret rescan (blocks unresolved critical/high issues)
   - Optional unit tests executed via `subprocess.run(..., timeout=5.0)` with a stripped environment (no leaked API keys!)
4. **Orchestrator (`agents/orchestrator.py`)**: Coordinates the full loop, enforces configurable max retries (1–3, default 2), and logs every step, timestamp, latency (ms), tool call, and retry transition into an observable **Execution Trace**.

> **Zero-Friction Fallback Mode:** If `GEMINI_API_KEY` is not set (or the LLM returns malformed JSON), PatchPilot gracefully warns the user and executes its full deterministic AST/regex auditor, rule-based patcher, and sandbox verifier so the app never crashes during a live demo.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    U["User Code + Optional Unit Tests"] --> O["Orchestrator<br/>(agents/orchestrator.py)"]
    O --> A["Agent 1: Auditor<br/>ast.parse + Regex Scanner + Gemini"]
    A -->|"AuditReport JSON"| P["Agent 2: Patcher<br/>Gemini / Deterministic Fixer"]
    P -->|"Candidate Patch + Diff"| V["Agent 3: Sandbox Verifier<br/>ast.parse · py_compile · Security Rescan · subprocess (5s)"]
    V -->|"passed = True"| R["Patched & Verified Dashboard<br/>Side-by-Side Diff · Audit Report · Execution Trace"]
    V -->|"passed = False<br/>error_trace (retries < max_retries)"| P
    V -->|"passed = False<br/>retries exhausted"| F["Failed Report + Diagnostics"]
```

---

## 🔁 How the Self-Healing Retry Loop Works

1. The **Auditor** runs once and emits a structured `AuditReport` (`severity`, `issues[]`, `summary`).
2. The **Patcher** generates **Attempt 1** (`attempt=0`) from the original code and audit report.
3. The **Verifier** executes syntax, compile, security rescan, and optional unit tests in a clean `tempfile.TemporaryDirectory()`.
4. If verification fails (`passed=False`) and `attempt < max_retries`:
   - The **Orchestrator** logs a `RETRY` event in the execution trace.
   - The exact `error_trace` (e.g., `AssertionError`, `ZeroDivisionError`, `SyntaxError`, or remaining security violation) and previous patched code are fed back into the **Patcher**.
   - The **Verifier** re-tests the regenerated patch.
5. The loop terminates immediately on `passed=True` (`Patched & Verified`) or after `max_retries` retries (`Failed`), preserving the full attempt history and diff.

---

## 📂 Project Structure

```text
PATCHPILOT/
├── .streamlit/
│   └── config.toml         # Native dark-mode theme configuration
├── agents/
│   ├── __init__.py         # Public package exports
│   ├── state.py            # Shared Pydantic state, reports, and trace schemas
│   ├── tools.py            # AST, regex scanner, diffing, safe JSON parser, sandbox runner
│   ├── auditor.py          # Agent 1 — Security & Bug Auditor
│   ├── patcher.py          # Agent 2 — Patch Generator
│   ├── verifier.py         # Agent 3 — Sandbox Verifier
│   └── orchestrator.py     # Multi-agent loop & self-healing retry controller
├── app.py                  # Dark-mode Streamlit dashboard UI
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
└── README.md               # Project documentation
```

---

## 🚀 Local Setup

1. **Clone / enter the project directory**
   ```bash
   cd PATCHPILOT
   ```

2. **Create and activate a virtual environment (recommended)**
   ```bash
   python -m venv .venv
   # Windows (PowerShell)
   .venv\Scripts\Activate.ps1
   # macOS / Linux
   source .venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure your Gemini API key (optional — Fallback/Mock mode works out of the box)**
   ```bash
   copy .env.example .env   # Windows
   # cp .env.example .env   # macOS / Linux
   ```
   Edit `.env` and set:
   ```env
   GEMINI_API_KEY=your_actual_gemini_api_key
   ```
   You can also paste a key directly into the sidebar override input during a live demo.

5. **Run PatchPilot**
   ```bash
   streamlit run app.py
   ```

---

## 🧪 Pre-Loaded 1-Click Demos

1. **Hardcoded Secret + Division Bug** — Removes a hardcoded API key into `os.environ.get(...)` and guards `calculate_average_order([])` against `ZeroDivisionError`.
2. **Broken Syntax + Bare Except** — Fixes missing colons, balances unclosed parentheses, and replaces bare `except:` with explicit exception handling.
3. **SQL Injection + Logic Error** — Converts concatenated SQL to parameterized `?` queries and fixes an inverted `status != 'active'` filter tested against an in-memory SQLite database.

---

## ☁️ Deploying to Streamlit Community Cloud

1. Push this repository to GitHub (make sure `.env` is **not** committed).
2. Go to [share.streamlit.io](https://share.streamlit.io) and click **New app**.
3. Select your repository, branch (`main`), and set **Main file path** to `app.py`.
4. Open **Advanced settings → Secrets** and add:
   ```toml
   GEMINI_API_KEY = "your_actual_gemini_api_key"
   ```
5. Click **Deploy**. PatchPilot automatically reads `GEMINI_API_KEY` from the environment (or runs cleanly in Fallback/Mock mode if omitted).

---

## 🛡️ Safety & Guardrails

- **Isolated Subprocess Sandbox:** Optional unit tests run via `python -I` inside a temporary directory that is destroyed immediately after execution.
- **Strict Timeout:** Subprocess execution is killed after 5 seconds to prevent infinite loops.
- **Environment Stripping:** Sensitive variables such as `GEMINI_API_KEY` are removed before invoking the test subprocess.
- **Malformed JSON Resilience:** `extract_json_safely()` handles markdown fences, prose wrappers, and trailing commas with automatic fallback so live demos never crash.
