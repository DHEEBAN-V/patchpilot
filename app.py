"""PatchPilot — Autonomous Code-Review, Bug-Triage & Self-Healing Patch Agent.

Streamlit dark-mode UI built for the Zyrelyx Global AI Hackathon.
Run with: streamlit run app.py
"""

from __future__ import annotations

import difflib
import hashlib
import html
import json
import os
from typing import Any

import streamlit as st
from dotenv import load_dotenv

from agents.orchestrator import PatchPilotOrchestrator
from agents.state import PipelineState
from agents.tools import get_gemini_client

load_dotenv()

# ── Page Config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PatchPilot · Autonomous Python Self-Healing Agent",
    page_icon="🛠️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Pre-loaded Demo Snippets ──────────────────────────────────────────────────
DEMO_SNIPPETS: dict[str, dict[str, str]] = {
    "Hardcoded Secret + Division Bug": {
        "short": "Secret + ZeroDiv",
        "code": '''# Payment analytics helper (contains hardcoded secret + division bug)
API_KEY = "sk-live-demo9876543210abcdef123456"

def get_auth_header():
    return {"Authorization": f"Bearer {API_KEY}"}

def calculate_average_order(orders):
    return sum(orders) / len(orders)
''',
        "tests": '''# Assertions executed inside the isolated 5s sandbox
assert isinstance(get_auth_header(), dict)
assert "Authorization" in get_auth_header()
assert calculate_average_order([100, 200, 300]) == 200.0
assert calculate_average_order([]) == 0.0
''',
    },
    "Broken Syntax + Bare Except": {
        "short": "Syntax + Except",
        "code": '''# User age parser (missing colon, unclosed parenthesis, and bare except)
def parse_user_age(raw_value)
    try:
        age = int(raw_value)
        if age < 0
            return 0
        return age
    except:
        return int(0
''',
        "tests": '''assert parse_user_age("29") == 29
assert parse_user_age("-5") == 0
assert parse_user_age("invalid") == 0
assert parse_user_age(None) == 0
''',
    },
    "SQL Injection + Logic Error": {
        "short": "SQLi + Logic",
        "code": '''import sqlite3

def get_active_orders(conn, customer_name):
    cursor = conn.cursor()
    query = "SELECT id, amount FROM orders WHERE status != 'active' AND customer = '" + customer_name + "'"
    cursor.execute(query)
    return cursor.fetchall()
''',
        "tests": '''import sqlite3

conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE orders (id INTEGER, customer TEXT, status TEXT, amount REAL)")
conn.executemany(
    "INSERT INTO orders VALUES (?, ?, ?, ?)",
    [
        (1, "alice", "active", 42.5),
        (2, "alice", "cancelled", 99.0),
        (3, "bob", "active", 15.0),
    ],
)
assert get_active_orders(conn, "alice") == [(1, 42.5)]
assert get_active_orders(conn, "alice' OR '1'='1") == []
''',
    },
}

DEFAULT_DEMO_NAME = "Hardcoded Secret + Division Bug"

# ── Custom Dark-Mode CSS ──────────────────────────────────────────────────────
CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg-main: #0b0f19;
    --bg-panel: #111827;
    --bg-elevated: #161f32;
    --border: #233047;
    --border-bright: #334566;
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --accent: #22d3ee;
    --accent-2: #6366f1;
    --ok: #10b981;
    --warn: #f59e0b;
    --err: #ef4444;
    --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

.block-container {
    padding-top: 1.4rem;
    padding-bottom: 3rem;
    max-width: 1380px;
}

/* Sidebar polish */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0d1322 0%, #090d16 100%);
    border-right: 1px solid var(--border);
}

/* Code editors */
textarea {
    font-family: var(--mono) !important;
    font-size: 0.86rem !important;
    line-height: 1.55 !important;
    background-color: #0d1424 !important;
    border: 1px solid var(--border) !important;
    border-radius: 10px !important;
    color: #e2e8f0 !important;
}
textarea:focus {
    border-color: var(--accent) !important;
    box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.35) !important;
}

/* Hero header */
.pp-hero {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding: 1.15rem 1.4rem;
    border-radius: 14px;
    background:
        radial-gradient(circle at top right, rgba(34, 211, 238, 0.14), transparent 46%),
        radial-gradient(circle at bottom left, rgba(99, 102, 241, 0.14), transparent 48%),
        var(--bg-panel);
    border: 1px solid var(--border);
    margin-bottom: 1.25rem;
}
.pp-brand {
    display: flex;
    align-items: center;
    gap: 0.85rem;
}
.pp-logo {
    width: 44px;
    height: 44px;
    border-radius: 11px;
    background: linear-gradient(135deg, #22d3ee 0%, #6366f1 100%);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.35rem;
    box-shadow: 0 6px 20px rgba(34, 211, 238, 0.25);
    flex-shrink: 0;
}
.pp-title {
    margin: 0;
    font-size: 1.6rem;
    font-weight: 800;
    letter-spacing: -0.03em;
    color: var(--text-primary);
    line-height: 1.15;
}
.pp-subtitle {
    margin: 0.18rem 0 0 0;
    font-size: 0.9rem;
    color: var(--text-secondary);
}
.pp-mode-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0.4rem 0.8rem;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    font-family: var(--mono);
    white-space: nowrap;
}
.pp-mode-live {
    background: rgba(16, 185, 129, 0.14);
    color: #34d399;
    border: 1px solid rgba(16, 185, 129, 0.35);
}
.pp-mode-mock {
    background: rgba(245, 158, 11, 0.14);
    color: #fbbf24;
    border: 1px solid rgba(245, 158, 11, 0.38);
}

/* Primary CTA button */
div.stButton > button[kind="primary"] {
    background: linear-gradient(90deg, #06b6d4 0%, #6366f1 100%);
    color: #ffffff;
    border: none;
    border-radius: 10px;
    font-weight: 700;
    letter-spacing: 0.01em;
    padding: 0.65rem 1.2rem;
    box-shadow: 0 6px 20px rgba(6, 182, 212, 0.25);
    transition: transform 0.12s ease, box-shadow 0.12s ease;
}
div.stButton > button[kind="primary"]:hover {
    transform: translateY(-1px);
    box-shadow: 0 8px 26px rgba(99, 102, 241, 0.38);
}

/* Metric cards */
.pp-metric-card {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1rem 1.15rem;
    height: 100%;
}
.pp-metric-label {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-secondary);
    font-weight: 600;
    margin-bottom: 0.35rem;
}
.pp-metric-value {
    font-size: 1.38rem;
    font-weight: 800;
    color: var(--text-primary);
    line-height: 1.2;
}
.pp-metric-sub {
    font-size: 0.78rem;
    color: var(--text-secondary);
    margin-top: 0.28rem;
    font-family: var(--mono);
}
.pp-status-ok { color: #34d399; }
.pp-status-fail { color: #f87171; }
.pp-status-warn { color: #fbbf24; }
.pp-status-accent { color: #22d3ee; }

/* Badges */
.pp-badge {
    display: inline-block;
    padding: 0.18rem 0.55rem;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    font-family: var(--mono);
}
.sev-critical { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.4); }
.sev-high { background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.4); }
.sev-medium { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }
.sev-low { background: rgba(56, 189, 248, 0.18); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.4); }
.sev-none { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.4); }
.src-badge { background: rgba(99, 102, 241, 0.16); color: #c7d2fe; border: 1px solid rgba(99, 102, 241, 0.35); }

/* Issue cards */
.pp-issue-card {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-left: 3px solid var(--border-bright);
    border-radius: 10px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.65rem;
}
.pp-issue-card.sev-border-critical { border-left-color: #ef4444; }
.pp-issue-card.sev-border-high { border-left-color: #f97316; }
.pp-issue-card.sev-border-medium { border-left-color: #f59e0b; }
.pp-issue-card.sev-border-low { border-left-color: #38bdf8; }
.pp-issue-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.4rem;
}
.pp-issue-type {
    font-family: var(--mono);
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--text-primary);
}
.pp-issue-line {
    font-family: var(--mono);
    font-size: 0.76rem;
    color: #93c5fd;
    background: rgba(59, 130, 246, 0.12);
    border: 1px solid rgba(59, 130, 246, 0.3);
    border-radius: 6px;
    padding: 0.1rem 0.45rem;
}
.pp-issue-desc {
    color: #e2e8f0;
    font-size: 0.88rem;
    margin-bottom: 0.35rem;
}
.pp-issue-fix {
    color: #a7f3d0;
    font-size: 0.83rem;
    background: rgba(16, 185, 129, 0.08);
    border: 1px solid rgba(16, 185, 129, 0.22);
    border-radius: 7px;
    padding: 0.4rem 0.65rem;
}

/* Diff viewer */
.pp-diff-box {
    background: #0a0f1c;
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: 0.81rem;
    line-height: 1.5;
    padding: 0.45rem 0;
}
.diff-line {
    padding: 0.08rem 0.9rem;
    white-space: pre;
    min-width: fit-content;
}
.diff-add { background: rgba(16, 185, 129, 0.16); color: #a7f3d0; }
.diff-del { background: rgba(239, 68, 68, 0.17); color: #fecaca; }
.diff-hunk { background: rgba(56, 189, 248, 0.12); color: #7dd3fc; font-weight: 600; }
.diff-meta { color: #94a3b8; font-weight: 600; }
.diff-ctx { color: #cbd5e1; }

/* Side-by-side table */
.pp-sbs-wrap {
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
    background: #0a0f1c;
}
table.pp-sbs {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 0.78rem;
    line-height: 1.48;
}
table.pp-sbs th {
    background: #131c30;
    color: #94a3b8;
    text-align: left;
    padding: 0.45rem 0.7rem;
    border-bottom: 1px solid var(--border);
    font-weight: 600;
}
table.pp-sbs td {
    padding: 0.1rem 0.55rem;
    white-space: pre;
    vertical-align: top;
    border-right: 1px solid #1a2438;
}
table.pp-sbs td.ln {
    width: 38px;
    min-width: 38px;
    text-align: right;
    color: #64748b;
    background: #0d1424;
    user-select: none;
}
table.pp-sbs td.sbs-del { background: rgba(239, 68, 68, 0.17); color: #fecaca; }
table.pp-sbs td.sbs-add { background: rgba(16, 185, 129, 0.16); color: #a7f3d0; }
table.pp-sbs td.sbs-empty { background: #0e1320; color: #475569; }
table.pp-sbs td.sbs-eq { color: #cbd5e1; }

/* Timeline cards */
.pp-trace-card {
    background: var(--bg-panel);
    border: 1px solid var(--border);
    border-left: 3px solid var(--accent);
    border-radius: 10px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.55rem;
}
.pp-trace-card.st-ok { border-left-color: #10b981; }
.pp-trace-card.st-warning { border-left-color: #f59e0b; }
.pp-trace-card.st-failed { border-left-color: #ef4444; }
.pp-trace-card.st-retry { border-left-color: #a78bfa; }
.pp-trace-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin-bottom: 0.3rem;
}
.pp-trace-agent {
    font-weight: 700;
    color: var(--text-primary);
    font-size: 0.92rem;
}
.pp-trace-meta {
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--text-secondary);
}
.pp-trace-body {
    font-size: 0.84rem;
    color: #cbd5e1;
}
.pp-summary-banner {
    background: rgba(34, 211, 238, 0.08);
    border: 1px solid rgba(34, 211, 238, 0.28);
    border-radius: 10px;
    padding: 0.75rem 1rem;
    margin-bottom: 0.85rem;
    color: #e0f2fe;
    font-size: 0.89rem;
}
.pp-patch-note {
    background: rgba(99, 102, 241, 0.09);
    border: 1px solid rgba(99, 102, 241, 0.28);
    border-radius: 10px;
    padding: 0.75rem 1rem;
    margin-bottom: 0.85rem;
    color: #e0e7ff;
    font-size: 0.87rem;
}

/* Tabs */
div[data-baseweb="tab-list"] {
    gap: 0.5rem;
    border-bottom: 1px solid var(--border);
}
button[data-baseweb="tab"] {
    background: transparent !important;
    border-radius: 8px 8px 0 0 !important;
    font-weight: 600 !important;
    color: #94a3b8 !important;
    padding: 0.55rem 0.95rem !important;
}
button[data-baseweb="tab"][aria-selected="true"] {
    color: #22d3ee !important;
    border-bottom: 2px solid #22d3ee !important;
}

/* Hide Streamlit footer clutter */
#MainMenu { visibility: hidden; }
footer { visibility: hidden; }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# ── Session State Initialization ──────────────────────────────────────────────
if "code_input" not in st.session_state:
    st.session_state["code_input"] = DEMO_SNIPPETS[DEFAULT_DEMO_NAME]["code"]
if "test_input" not in st.session_state:
    st.session_state["test_input"] = DEMO_SNIPPETS[DEFAULT_DEMO_NAME]["tests"]
if "active_label" not in st.session_state:
    st.session_state["active_label"] = DEFAULT_DEMO_NAME
if "run_history" not in st.session_state:
    st.session_state["run_history"] = []  # List[PipelineState], newest first, max 5
if "selected_run_id" not in st.session_state:
    st.session_state["selected_run_id"] = None
if "last_upload_hash" not in st.session_state:
    st.session_state["last_upload_hash"] = ""


def _load_demo_callback(demo_name: str) -> None:
    st.session_state["code_input"] = DEMO_SNIPPETS[demo_name]["code"]
    st.session_state["test_input"] = DEMO_SNIPPETS[demo_name]["tests"]
    st.session_state["active_label"] = demo_name


def _select_history_run(run_id: str) -> None:
    st.session_state["selected_run_id"] = run_id


def _render_unified_diff_html(diff_text: str) -> str:
    if not diff_text.strip():
        return '<div class="pp-diff-box"><div class="diff-line diff-ctx">No differences — patched code matches the original code.</div></div>'
    rows: list[str] = []
    for raw_line in diff_text.splitlines():
        esc = html.escape(raw_line) or " "
        if raw_line.startswith(("+++", "---")):
            cls = "diff-meta"
        elif raw_line.startswith("@@"):
            cls = "diff-hunk"
        elif raw_line.startswith("+"):
            cls = "diff-add"
        elif raw_line.startswith("-"):
            cls = "diff-del"
        else:
            cls = "diff-ctx"
        rows.append(f'<div class="diff-line {cls}">{esc}</div>')
    return f'<div class="pp-diff-box">{"".join(rows)}</div>'


def _render_side_by_side_html(original: str, patched: str) -> str:
    orig_lines = original.splitlines()
    patch_lines = patched.splitlines()
    matcher = difflib.SequenceMatcher(None, orig_lines, patch_lines)
    rows: list[str] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                ln_o = i1 + offset + 1
                ln_p = j1 + offset + 1
                txt = html.escape(orig_lines[i1 + offset])
                rows.append(
                    f"<tr><td class='ln'>{ln_o}</td><td class='sbs-eq'>{txt}</td>"
                    f"<td class='ln'>{ln_p}</td><td class='sbs-eq'>{txt}</td></tr>"
                )
        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for offset in range(span):
                if i1 + offset < i2:
                    l_cell = f"<td class='ln'>{i1 + offset + 1}</td><td class='sbs-del'>{html.escape(orig_lines[i1 + offset])}</td>"
                else:
                    l_cell = "<td class='ln'></td><td class='sbs-empty'></td>"
                if j1 + offset < j2:
                    r_cell = f"<td class='ln'>{j1 + offset + 1}</td><td class='sbs-add'>{html.escape(patch_lines[j1 + offset])}</td>"
                else:
                    r_cell = "<td class='ln'></td><td class='sbs-empty'></td>"
                rows.append(f"<tr>{l_cell}{r_cell}</tr>")
        elif tag == "delete":
            for idx in range(i1, i2):
                rows.append(
                    f"<tr><td class='ln'>{idx + 1}</td><td class='sbs-del'>{html.escape(orig_lines[idx])}</td>"
                    f"<td class='ln'></td><td class='sbs-empty'></td></tr>"
                )
        elif tag == "insert":
            for idx in range(j1, j2):
                rows.append(
                    f"<tr><td class='ln'></td><td class='sbs-empty'></td>"
                    f"<td class='ln'>{idx + 1}</td><td class='sbs-add'>{html.escape(patch_lines[idx])}</td></tr>"
                )

    return (
        '<div class="pp-sbs-wrap">'
        '<table class="pp-sbs">'
        "<thead><tr><th>#</th><th>Original Code (original.py)</th><th>#</th><th>Patched Code (patched_code.py)</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )


def _format_ms(ms: float) -> str:
    if ms >= 1000:
        return f"{ms / 1000:.2f} s"
    return f"{ms:.0f} ms"


def _get_selected_state() -> PipelineState | None:
    history: list[PipelineState] = st.session_state["run_history"]
    if not history:
        return None
    selected_id = st.session_state["selected_run_id"]
    for item in history:
        if item.run_id == selected_id:
            return item
    return history[0]


# ── Sidebar Controls ──────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("### ⚙️ Control Plane")
    env_key_present = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    api_key_override = st.text_input(
        "GEMINI_API_KEY",
        type="password",
        placeholder="Optional override (reads .env by default)",
        help="Passed directly to the google-genai SDK using gemini-2.5-flash. Leave blank to use .env or Fallback/Mock mode.",
    )
    resolved_key = (api_key_override or "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    live_client, fallback_msg = get_gemini_client(resolved_key)
    is_live = live_client is not None

    if is_live:
        st.success("Live Gemini mode ready (`gemini-2.5-flash`).")
    else:
        source_note = "Override invalid or empty." if api_key_override else fallback_msg
        st.warning(f"**Fallback/Mock Mode Active**\n\n{source_note}")

    max_retries = st.slider(
        "Max Self-Healing Retries",
        min_value=1,
        max_value=3,
        value=2,
        step=1,
        help="If Sandbox Verifier fails, Patcher automatically retries with the error traceback up to this many times.",
    )

    st.divider()
    st.markdown("### ⚡ 1-Click Buggy Demos")
    st.caption("Load a realistic defective snippet + unit tests:")
    for demo_name in DEMO_SNIPPETS:
        st.button(
            demo_name,
            key=f"demo_btn_{demo_name}",
            use_container_width=True,
            on_click=_load_demo_callback,
            args=(demo_name,),
        )

    st.divider()
    st.markdown("### 🕘 Session History (Last 5)")
    history: list[PipelineState] = st.session_state["run_history"]
    if not history:
        st.caption("No runs yet. Execute an audit to populate session memory.")
    else:
        for run_item in history:
            icon = "✅" if run_item.overall_status == "Patched & Verified" else "❌"
            issues_cnt = len(run_item.audit_report.issues) if run_item.audit_report else 0
            is_active = st.session_state["selected_run_id"] == run_item.run_id
            btn_label = f"{icon} {run_item.label[:22]} · {issues_cnt} issues · {_format_ms(run_item.total_latency_ms)}"
            st.button(
                btn_label,
                key=f"hist_{run_item.run_id}",
                use_container_width=True,
                type="primary" if is_active else "secondary",
                on_click=_select_history_run,
                args=(run_item.run_id,),
            )
        if st.button("Clear History", use_container_width=True):
            st.session_state["run_history"] = []
            st.session_state["selected_run_id"] = None
            st.rerun()

# ── Header ────────────────────────────────────────────────────────────────────
mode_class = "pp-mode-live" if is_live else "pp-mode-mock"
mode_text = "● LIVE · gemini-2.5-flash" if is_live else "● FALLBACK / MOCK MODE"
st.markdown(
    f"""
    <div class="pp-hero">
        <div class="pp-brand">
            <div class="pp-logo">🛠️</div>
            <div>
                <h1 class="pp-title">PatchPilot</h1>
                <p class="pp-subtitle">Autonomous Code-Review, Bug-Triage &amp; Self-Healing Patch Agent for Python</p>
            </div>
        </div>
        <div class="pp-mode-pill {mode_class}">{html.escape(mode_text)}</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# ── Main Input Area ───────────────────────────────────────────────────────────
in_col, test_col = st.columns([1.45, 1], gap="medium")

with in_col:
    up_left, up_right = st.columns([1.6, 1])
    with up_left:
        st.markdown("#### Source Code (Python)")
    with up_right:
        uploaded = st.file_uploader(
            "Upload .py file",
            type=["py"],
            label_visibility="collapsed",
        )
        if uploaded is not None:
            raw_bytes = uploaded.getvalue()
            file_hash = hashlib.md5(raw_bytes).hexdigest()
            if file_hash != st.session_state["last_upload_hash"]:
                st.session_state["last_upload_hash"] = file_hash
                st.session_state["code_input"] = raw_bytes.decode("utf-8", errors="replace")
                st.session_state["active_label"] = uploaded.name
                st.rerun()

    code_text = st.text_area(
        "Python code editor",
        key="code_input",
        height=270,
        label_visibility="collapsed",
        placeholder="Paste buggy or vulnerable Python code here...",
    )

with test_col:
    st.markdown("#### Optional Unit Tests / Assertions")
    st.caption("Executed in an isolated temp sandbox with a strict 5-second timeout.")
    test_text = st.text_area(
        "Optional unit test snippet",
        key="test_input",
        height=230,
        label_visibility="collapsed",
        placeholder="assert my_func(2, 3) == 5",
    )

action_left, action_right = st.columns([1.5, 2.5])
with action_left:
    run_clicked = st.button(
        "🚀 Run Autonomous Audit & Patch",
        type="primary",
        use_container_width=True,
    )
with action_right:
    if not is_live:
        st.caption(
            "No `GEMINI_API_KEY` detected — deterministic AST, regex security scan, patcher, and sandbox verifier remain fully functional."
        )
    else:
        st.caption(
            f"Pipeline: `Auditor` → `Patcher` → `Verifier` (self-healing retry loop, up to {max_retries} retry attempt(s))."
        )

# ── Execute Multi-Agent Loop ──────────────────────────────────────────────────
if run_clicked:
    if not code_text.strip():
        st.error("Please enter Python code or load a demo snippet before running PatchPilot.")
    else:
        status_container = st.status("Initializing PatchPilot multi-agent pipeline...", expanded=True)

        def _on_step(step: Any) -> None:
            icon_map = {"ok": "✅", "warning": "⚠️", "failed": "❌", "retry": "🔁"}
            icon = icon_map.get(step.status, "•")
            status_container.write(
                f"{icon} **{step.agent}** — {step.action} "
                f"(`{step.latency_ms:.0f} ms`): {step.output_summary}"
            )

        orchestrator = PatchPilotOrchestrator(
            api_key=resolved_key,
            model_name="gemini-2.5-flash",
            test_timeout_s=5.0,
        )
        run_state = orchestrator.run(
            code_text,
            test_code=test_text,
            max_retries=max_retries,
            label=st.session_state.get("active_label", "Custom Snippet"),
            on_step=_on_step,
        )

        if run_state.overall_status == "Patched & Verified":
            status_container.update(
                label=f"PatchPilot complete — Patched & Verified in {_format_ms(run_state.total_latency_ms)}",
                state="complete",
                expanded=False,
            )
        else:
            status_container.update(
                label=f"PatchPilot finished — Verification Failed after {run_state.retries_used} retry attempt(s)",
                state="error",
                expanded=True,
            )

        # Save to session memory (keep last 5 runs)
        updated_history: list[PipelineState] = [run_state] + list(st.session_state["run_history"])
        st.session_state["run_history"] = updated_history[:5]
        st.session_state["selected_run_id"] = run_state.run_id

# ── Results Dashboard ─────────────────────────────────────────────────────────
state = _get_selected_state()

if state is None:
    st.markdown(
        """
        <div class="pp-summary-banner" style="margin-top:1.1rem;">
            <strong>Ready for liftoff.</strong> Load one of the 3 buggy demos in the sidebar (or paste your own Python code) and click
            <strong>Run Autonomous Audit &amp; Patch</strong> to watch <code>Auditor → Patcher → Verifier</code> audit, patch, and verify your code automatically.
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.stop()

st.divider()

# Top comparison notice when inspecting history
all_runs: list[PipelineState] = st.session_state["run_history"]
if len(all_runs) > 1:
    comp_parts = [
        f"Viewing run <code>{html.escape(state.run_id)}</code> (<strong>{html.escape(state.label)}</strong> · {state.mode.upper()})"
    ]
    latest = all_runs[0]
    if state.run_id != latest.run_id:
        comp_parts.append(
            f"· Most recent run is <code>{html.escape(latest.run_id)}</code> ({html.escape(latest.overall_status)}, {_format_ms(latest.total_latency_ms)})."
        )
    else:
        prev = all_runs[1]
        prev_issues = len(prev.audit_report.issues) if prev.audit_report else 0
        curr_issues = len(state.audit_report.issues) if state.audit_report else 0
        delta_issues = curr_issues - prev_issues
        delta_ms = state.total_latency_ms - prev.total_latency_ms
        comp_parts.append(
            f"· vs previous run <code>{html.escape(prev.run_id)}</code>: "
            f"{delta_issues:+d} issues, {delta_ms:+.0f} ms latency."
        )
    st.markdown(f'<div class="pp-summary-banner">{" ".join(comp_parts)}</div>', unsafe_allow_html=True)

if state.mode == "mock" and state.fallback_reason:
    st.info(f"ℹ️ **Mock/Fallback Mode:** {state.fallback_reason}")

# Top Metric Cards
issues_count = len(state.audit_report.issues) if state.audit_report else 0
severity_str = state.audit_report.severity.upper() if state.audit_report else "NONE"
status_cls = "pp-status-ok" if state.overall_status == "Patched & Verified" else "pp-status-fail"
status_icon = "✓" if state.overall_status == "Patched & Verified" else "✕"
sev_cls = {
    "CRITICAL": "pp-status-fail",
    "HIGH": "pp-status-warn",
    "MEDIUM": "pp-status-warn",
    "LOW": "pp-status-accent",
    "NONE": "pp-status-ok",
}.get(severity_str, "pp-status-accent")

m1, m2, m3, m4 = st.columns(4)
with m1:
    st.markdown(
        f"""
        <div class="pp-metric-card">
            <div class="pp-metric-label">Overall Status</div>
            <div class="pp-metric-value {status_cls}">{status_icon} {html.escape(state.overall_status)}</div>
            <div class="pp-metric-sub">stage: {html.escape(state.final_verification.stage if state.final_verification else 'pending')}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
with m2:
    st.markdown(
        f"""
        <div class="pp-metric-card">
            <div class="pp-metric-label">Issues Found</div>
            <div class="pp-metric-value {sev_cls}">{issues_count}</div>
            <div class="pp-metric-sub">max severity: {html.escape(severity_str)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
with m3:
    st.markdown(
        f"""
        <div class="pp-metric-card">
            <div class="pp-metric-label">Retry Attempts Used</div>
            <div class="pp-metric-value pp-status-accent">{state.retries_used} / {state.max_retries}</div>
            <div class="pp-metric-sub">{len(state.patch_history)} total patch attempt(s)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
with m4:
    st.markdown(
        f"""
        <div class="pp-metric-card">
            <div class="pp-metric-label">Total Latency</div>
            <div class="pp-metric-value">{html.escape(_format_ms(state.total_latency_ms))}</div>
            <div class="pp-metric-sub">run {html.escape(state.run_id)} · {html.escape(state.mode.upper())}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

st.write("")

# ── Result Tabs ───────────────────────────────────────────────────────────────
tab_diff, tab_audit, tab_trace = st.tabs(
    [
        "🔀 Side-by-Side Diff",
        f"🛡️ Audit Report ({issues_count})",
        f"🧭 Agent Execution Trace ({len(state.execution_trace)})",
    ]
)

# ── Tab 1: Side-by-Side Diff ──────────────────────────────────────────────────
with tab_diff:
    patch = state.current_patch
    if patch:
        bullets = ""
        if patch.changes_summary:
            li = "".join(f"<li>{html.escape(item)}</li>" for item in patch.changes_summary)
            bullets = f'<ul style="margin:0.45rem 0 0 1.2rem;padding:0;">{li}</ul>'
        st.markdown(
            f'<div class="pp-patch-note"><strong>Patcher Explanation (Attempt {patch.attempt + 1}):</strong> '
            f'{html.escape(patch.explanation)}{bullets}</div>',
            unsafe_allow_html=True,
        )

    diff_view_mode = st.radio(
        "Diff view",
        options=["Side-by-Side", "Unified Diff (difflib.unified_diff)"],
        horizontal=True,
        label_visibility="collapsed",
    )
    if diff_view_mode == "Side-by-Side":
        st.markdown(
            _render_side_by_side_html(state.original_code, state.final_code),
            unsafe_allow_html=True,
        )
        with st.expander("View Raw Color-Coded Unified Diff (`difflib.unified_diff`)", expanded=False):
            st.markdown(_render_unified_diff_html(state.final_diff), unsafe_allow_html=True)
    else:
        st.markdown(_render_unified_diff_html(state.final_diff), unsafe_allow_html=True)

    st.write("")
    dl_left, dl_right = st.columns([3, 1])
    with dl_left:
        st.markdown("##### Copyable Final Patched Code (`patched_code.py`)")
    with dl_right:
        st.download_button(
            label="⬇️ Download patched_code.py",
            data=state.final_code,
            file_name="patched_code.py",
            mime="text/x-python",
            use_container_width=True,
        )
    st.code(state.final_code, language="python")

# ── Tab 2: Audit Report ───────────────────────────────────────────────────────
with tab_audit:
    report = state.audit_report
    if report is None:
        st.info("No audit report available.")
    else:
        sev_lower = report.severity.lower()
        syntax_badge = (
            '<span class="pp-badge sev-none">SYNTAX VALID</span>'
            if report.syntax_valid
            else '<span class="pp-badge sev-critical">SYNTAX ERROR</span>'
        )
        engine_badge = (
            '<span class="pp-badge src-badge">STATIC + GEMINI</span>'
            if report.used_llm
            else '<span class="pp-badge src-badge">STATIC ANALYZER</span>'
        )
        st.markdown(
            f"""
            <div class="pp-summary-banner">
                <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.4rem;">
                    <span class="pp-badge sev-{html.escape(sev_lower)}">SEVERITY: {html.escape(report.severity.upper())}</span>
                    {syntax_badge}
                    {engine_badge}
                </div>
                {html.escape(report.summary)}
            </div>
            """,
            unsafe_allow_html=True,
        )

        if not report.issues:
            st.success("Clean bill of health — no vulnerabilities or bugs were flagged.")
        else:
            all_sevs = sorted({i.severity for i in report.issues})
            selected_sevs = st.multiselect(
                "Filter by severity",
                options=all_sevs,
                default=all_sevs,
            )
            filtered = [i for i in report.issues if i.severity in selected_sevs]

            for issue in filtered:
                line_label = f"Line {issue.line}" if issue.line > 0 else "File-level"
                st.markdown(
                    f"""
                    <div class="pp-issue-card sev-border-{html.escape(issue.severity)}">
                        <div class="pp-issue-head">
                            <span class="pp-badge sev-{html.escape(issue.severity)}">{html.escape(issue.severity)}</span>
                            <span class="pp-issue-line">{html.escape(line_label)}</span>
                            <span class="pp-issue-type">{html.escape(issue.type)}</span>
                            <span class="pp-badge src-badge">{html.escape(issue.source)}</span>
                        </div>
                        <div class="pp-issue-desc">{html.escape(issue.description)}</div>
                        <div class="pp-issue-fix"><strong>Fix Strategy:</strong> {html.escape(issue.fix_strategy)}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with st.expander("Tabular View", expanded=False):
                table_rows = [
                    {
                        "Line": i.line if i.line > 0 else "—",
                        "Severity": i.severity.upper(),
                        "Type": i.type,
                        "Source": i.source,
                        "Description": i.description,
                        "Fix Strategy": i.fix_strategy,
                    }
                    for i in filtered
                ]
                st.dataframe(table_rows, use_container_width=True, hide_index=True)

            with st.expander("Raw Structured Audit JSON", expanded=False):
                st.code(json.dumps(report.to_public_dict(), indent=2), language="json")

# ── Tab 3: Agent Execution Trace ──────────────────────────────────────────────
with tab_trace:
    # Verification checks summary matrix for the latest attempt
    if state.final_verification and state.final_verification.checks:
        st.markdown("##### Final Sandbox Verification Matrix")
        check_cols = st.columns(len(state.final_verification.checks))
        for col, chk in zip(check_cols, state.final_verification.checks):
            cls = "pp-status-ok" if chk.passed else "pp-status-fail"
            sym = "✓ PASS" if chk.passed else "✕ FAIL"
            with col:
                st.markdown(
                    f"""
                    <div class="pp-metric-card" style="padding:0.75rem 0.9rem;">
                        <div class="pp-metric-label">{html.escape(chk.name)}</div>
                        <div class="pp-metric-value {cls}" style="font-size:1.05rem;">{sym}</div>
                        <div class="pp-metric-sub">{chk.duration_ms:.1f} ms</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        st.write("")

    st.markdown("##### Step-by-Step Multi-Agent Timeline")
    for step in state.execution_trace:
        status_badge_map = {
            "ok": ("sev-none", "OK"),
            "warning": ("sev-medium", "WARNING"),
            "failed": ("sev-critical", "FAILED"),
            "retry": ("src-badge", "RETRY"),
        }
        badge_cls, badge_lbl = status_badge_map.get(step.status, ("src-badge", step.status.upper()))
        st.markdown(
            f"""
            <div class="pp-trace-card st-{html.escape(step.status)}">
                <div class="pp-trace-top">
                    <div>
                        <span class="pp-badge {badge_cls}">#{step.step_number} {html.escape(badge_lbl)}</span>
                        <span class="pp-trace-agent" style="margin-left:0.45rem;">{html.escape(step.agent)} · {html.escape(step.action)}</span>
                    </div>
                    <div class="pp-trace-meta">{html.escape(step.timestamp)} · {step.latency_ms:.1f} ms</div>
                </div>
                <div class="pp-trace-body">
                    <div><strong>Input:</strong> {html.escape(step.inputs_summary)}</div>
                    <div style="margin-top:0.18rem;"><strong>Output:</strong> {html.escape(step.output_summary)}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if step.tool_calls or step.details:
            with st.expander(f"Inspect step #{step.step_number} tool calls & details ({step.agent})", expanded=False):
                if step.tool_calls:
                    st.markdown("**Tool Calls**")
                    st.json(step.tool_calls)
                if step.details:
                    st.markdown("**Payload / Diagnostics**")
                    st.json(step.details)

    if state.final_verification and (state.final_verification.error_trace or state.final_verification.stdout):
        with st.expander("Final Verification stdout / stderr / error_trace", expanded=not state.final_verification.passed):
            if state.final_verification.error_trace:
                st.error(state.final_verification.error_trace)
            if state.final_verification.stdout:
                st.markdown("**stdout**")
                st.code(state.final_verification.stdout, language="text")
            if state.final_verification.stderr:
                st.markdown("**stderr**")
                st.code(state.final_verification.stderr, language="text")
