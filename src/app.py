"""
app.py  ─  Main Streamlit Web Application
-----------------------------------------
This is the ONLY file the user interacts with.
It builds the entire web page, handles uploads,
calls the analyzer and Gemini, and displays results.

How Streamlit works (simple version):
    • You write Python code that looks like normal code.
    • Streamlit magically turns every st.xxx() call into a
      web element (button, text box, chart, etc.).
    • Every time the user clicks something, the ENTIRE script
      re-runs from top to bottom, re-drawing the page.

Run this file:
    streamlit run src/app.py
"""

import sys, os
# Make sure Python can find our other files in the src/ folder
sys.path.insert(0, os.path.dirname(__file__))

import streamlit as st
from analyzer import SecurityAnalyzer
from gemini_reviewer import ai_review


# -----------------------------------------------------------------------
# PAGE CONFIGURATION  (must be the FIRST st.xxx call in the file)
# -----------------------------------------------------------------------
st.set_page_config(
    page_title="AI Code Security Scanner",
    page_icon="🔒",
    layout="wide",                # use full width of the browser
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------
# CUSTOM CSS  — colours, fonts, and small style tweaks
# -----------------------------------------------------------------------
st.markdown("""
<style>
    /* Google Font import */
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@300;400;600;700&display=swap');

    /* Root page background */
    .stApp {
        background: #0f1117;
        color: #e2e8f0;
        font-family: 'Inter', sans-serif;
    }

    /* Main header */
    .main-header {
        text-align: center;
        padding: 32px 0 8px 0;
    }
    .main-header h1 {
        font-family: 'Inter', sans-serif;
        font-weight: 700;
        font-size: 2.2rem;
        background: linear-gradient(135deg, #60a5fa, #a78bfa);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin: 0;
    }
    .main-header p {
        color: #64748b;
        font-size: 0.95rem;
        margin: 6px 0 0 0;
    }

    /* Score badge */
    .score-badge {
        display: inline-block;
        border-radius: 12px;
        padding: 14px 28px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 1.6rem;
        font-weight: 600;
        text-align: center;
    }
    .score-critical { background: #1f1520; color: #f87171; border: 1px solid #7f1d1d; }
    .score-high     { background: #1a1a0f; color: #fb923c; border: 1px solid #78350f; }
    .score-medium   { background: #1a1a10; color: #facc15; border: 1px solid #713f12; }
    .score-good     { background: #0f1a14; color: #34d399; border: 1px solid #064e3b; }

    /* Metric cards row */
    .metric-row {
        display: flex;
        gap: 10px;
        margin: 16px 0;
    }
    .metric-card {
        flex: 1;
        border-radius: 10px;
        padding: 14px 10px;
        text-align: center;
        background: #161821;
        border: 1px solid #2a2d3a;
    }
    .metric-card .number { font-family: 'JetBrains Mono', monospace; font-size: 1.5rem; font-weight: 600; }
    .metric-card .label  { font-size: 0.72rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 2px; }
    .mc-critical .number { color: #f87171; }
    .mc-high     .number { color: #fb923c; }
    .mc-medium   .number { color: #facc15; }
    .mc-low      .number { color: #34d399; }

    /* Finding card */
    .finding-card {
        background: #161821;
        border-radius: 10px;
        border-left: 4px solid #64748b;
        padding: 16px 18px;
        margin-bottom: 10px;
    }
    .finding-card.sev-CRITICAL { border-left-color: #f87171; }
    .finding-card.sev-HIGH     { border-left-color: #fb923c; }
    .finding-card.sev-MEDIUM   { border-left-color: #facc15; }
    .finding-card.sev-LOW      { border-left-color: #34d399; }

    .finding-header {
        display: flex;
        align-items: center;
        gap: 10px;
        margin-bottom: 8px;
    }
    .sev-badge {
        font-size: 0.65rem;
        font-weight: 700;
        padding: 3px 8px;
        border-radius: 4px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .sev-badge.CRITICAL { background: #7f1d1d; color: #fca5a5; }
    .sev-badge.HIGH     { background: #78350f; color: #fdba74; }
    .sev-badge.MEDIUM   { background: #713f12; color: #fcd34d; }
    .sev-badge.LOW      { background: #064e3b; color: #6ee7b7; }

    .finding-title { font-weight: 600; font-size: 0.95rem; }
    .finding-line  { font-size: 0.75rem; color: #64748b; }
    .finding-cwe   { font-size: 0.7rem; color: #475569; font-family: 'JetBrains Mono', monospace; }

    .finding-code {
        background: #0d0f14;
        border-radius: 6px;
        padding: 8px 12px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.82rem;
        color: #fbbf24;
        margin: 10px 0;
        overflow-x: auto;
        white-space: pre;
    }

    .finding-explanation {
        font-size: 0.82rem;
        color: #94a3b8;
        margin: 6px 0;
        line-height: 1.5;
    }

    .finding-fix {
        background: #0a1a14;
        border: 1px solid #064e3b;
        border-radius: 6px;
        padding: 10px 12px;
        margin-top: 10px;
        font-size: 0.8rem;
        color: #6ee7b7;
        white-space: pre-wrap;
        font-family: 'JetBrains Mono', monospace;
    }
    .finding-fix-label {
        font-size: 0.7rem;
        color: #34d399;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 4px;
    }

    /* AI section */
    .ai-box {
        background: #161821;
        border: 1px solid #2a2d3a;
        border-radius: 10px;
        padding: 18px;
        margin-top: 8px;
        font-size: 0.85rem;
        color: #cbd5e1;
        line-height: 1.7;
        white-space: pre-wrap;
    }
    .ai-box h3, .ai-box h4 { color: #a78bfa; margin: 12px 0 4px 0; font-size: 0.95rem; }
    .ai-box code { background: #0d0f14; padding: 2px 6px; border-radius: 4px; font-size: 0.78rem; color: #fbbf24; }

    /* Pass / Fail banner */
    .verdict-pass {
        background: #0a1a14; border: 1px solid #064e3b; border-radius: 8px;
        padding: 12px 18px; text-align: center; font-weight: 600; color: #34d399; margin-top: 12px;
    }
    .verdict-fail {
        background: #1f1520; border: 1px solid #7f1d1d; border-radius: 8px;
        padding: 12px 18px; text-align: center; font-weight: 600; color: #f87171; margin-top: 12px;
    }

    /* Sidebar tweaks */
    .sidebar-section { margin-bottom: 20px; }
    .sidebar-section h4 { color: #a78bfa; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 6px; }

    /* Hide default Streamlit chrome */
    #MainMenu { visibility: hidden; }
    footer { visibility: hidden; }
    .reportview-container .main .block-container { padding-top: 0; }
</style>
""", unsafe_allow_html=True)


# -----------------------------------------------------------------------
# HELPER: render one finding card
# -----------------------------------------------------------------------
def render_finding(finding: dict, index: int):
    sev = finding["severity"]
    st.markdown(f"""
    <div class="finding-card sev-{sev}">
        <div class="finding-header">
            <span class="sev-badge {sev}">{sev}</span>
            <span class="finding-title">#{index} — {finding['title']}</span>
            <span class="finding-line">Line {finding['line']}</span>
            <span class="finding-cwe">{finding['cwe']}</span>
        </div>
        <div class="finding-code">{finding['code']}</div>
        <div class="finding-explanation">📖 {finding['explanation']}</div>
        <div>
            <div class="finding-fix-label">💡 How to fix</div>
            <div class="finding-fix">{finding['fix']}</div>
        </div>
    </div>
    """, unsafe_allow_html=True)


# -----------------------------------------------------------------------
# HELPER: score badge
# -----------------------------------------------------------------------
def render_score(score: int):
    if   score >= 90: cls = "score-good"
    elif score >= 70: cls = "score-medium"
    elif score >= 50: cls = "score-high"
    else:             cls = "score-critical"

    st.markdown(f"""
    <div style="text-align:center; margin: 16px 0;">
        <div class="score-badge {cls}">Security Score: {score} / 100</div>
    </div>
    """, unsafe_allow_html=True)


# -----------------------------------------------------------------------
# HELPER: metric cards row
# -----------------------------------------------------------------------
def render_metrics(counts: dict):
    st.markdown(f"""
    <div class="metric-row">
        <div class="metric-card mc-critical"><div class="number">{counts['CRITICAL']}</div><div class="label">Critical</div></div>
        <div class="metric-card mc-high">    <div class="number">{counts['HIGH']}</div>    <div class="label">High</div></div>
        <div class="metric-card mc-medium">  <div class="number">{counts['MEDIUM']}</div>  <div class="label">Medium</div></div>
        <div class="metric-card mc-low">     <div class="number">{counts['LOW']}</div>     <div class="label">Low</div></div>
    </div>
    """, unsafe_allow_html=True)


# -----------------------------------------------------------------------
# SAMPLE CODE snippets used by the sidebar buttons
# -----------------------------------------------------------------------
SAMPLE_VULNERABLE = """\
import os
import pickle
import hashlib
import random

# --- credentials ---
password   = "admin123"
api_key    = "sk-abcd1234secret"
secret     = "my_app_secret_token"

# --- database query (SQL injection) ---
username = input("Enter username: ")
query    = "SELECT * FROM users WHERE name = '" + username + "'"

# --- running shell commands ---
cmd = input("Command: ")
os.system(cmd)

# --- weak crypto ---
hashed = hashlib.md5(password.encode()).hexdigest()
session_id = random.randint(100000, 999999)

# --- unsafe deserialization ---
raw_data = open("data.pkl", "rb").read()
obj = pickle.loads(raw_data)

# --- debug left on ---
debug = True
"""

SAMPLE_SECURE = """\
import os
import secrets
import hashlib
import json

# --- credentials from environment (safe!) ---
password   = os.getenv("DB_PASSWORD")
api_key    = os.getenv("API_KEY")

# --- parameterized SQL query (safe!) ---
def get_user(username: str):
    query = "SELECT * FROM users WHERE name = ?"
    cursor.execute(query, (username,))
    return cursor.fetchone()

# --- strong crypto ---
hashed     = hashlib.sha256(password.encode()).hexdigest()
session_id = secrets.token_hex(32)

# --- safe deserialization ---
with open("data.json") as f:
    obj = json.load(f)

# --- debug off ---
debug = False
"""


# -----------------------------------------------------------------------
# PAGE LAYOUT
# -----------------------------------------------------------------------

# ── Header ─────────────────────────────────────────────────────────────
st.markdown("""
<div class="main-header">
    <h1>🔒 AI Code Security Scanner</h1>
    <p>Combines pattern-based detection with Google Gemini AI for deep analysis</p>
</div>
""", unsafe_allow_html=True)


# ── Sidebar ────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("<div class='sidebar-section'>", unsafe_allow_html=True)
    st.markdown("<h4>🧪 Quick Test</h4>", unsafe_allow_html=True)

    col_s1, col_s2 = st.columns(2)
    load_vuln  = col_s1.button("🐛 Vulnerable", use_container_width=True)
    load_safe  = col_s2.button("✅ Secure",     use_container_width=True)

    if load_vuln:
        st.session_state["code"] = SAMPLE_VULNERABLE
    if load_safe:
        st.session_state["code"] = SAMPLE_SECURE

    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("<div class='sidebar-section'>", unsafe_allow_html=True)
    st.markdown("<h4>🤖 Analysis Mode</h4>", unsafe_allow_html=True)
    use_ai = st.toggle("Enable Gemini AI (FREE)", value=True,
                       help="Sends code to Google Gemini for a deeper review. Requires GEMINI_API_KEY in your .env file.")
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("<div class='sidebar-section'>", unsafe_allow_html=True)
    st.markdown("<h4>📖 How It Works</h4>", unsafe_allow_html=True)
    st.markdown("""
    1. **Pattern Scan** — checks every line against known vulnerability signatures (instant, offline).
    2. **Gemini AI** — sends your code to Google's free AI for a contextual deep review.
    3. **Score** — combines both results into a single 0–100 security score.
    """, unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("<div class='sidebar-section'>", unsafe_allow_html=True)
    st.markdown("<h4>🔐 Setup Gemini Key</h4>", unsafe_allow_html=True)
    st.markdown("""
    1. Go to [AI Studio](https://aistudio.google.com/app/apikey)
    2. Click **Create API Key**
    3. Copy the key
    4. Paste into your `.env` file:
    `GEMINI_API_KEY=AIza…`
    """, unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)


# ── Main area ──────────────────────────────────────────────────────────
left, right = st.columns([1, 1], gap="medium")

# ── LEFT: code input ──────────────────────────────────────────────────
with left:
    st.markdown("#### 📝 Your Code")

    # File uploader
    uploaded = st.file_uploader("Upload a .py file (optional)", type=["py"], label_visibility="collapsed")
    if uploaded:
        st.session_state["code"] = uploaded.read().decode("utf-8")

    # Text area — pre-filled from session state (set by sidebar buttons or uploader)
    code_text = st.text_area(
        "Or paste / type your Python code here:",
        value=st.session_state.get("code", ""),
        height=420,
        placeholder="# Paste your Python code here\npassword = 'admin123'\n",
        key="code_input",
    )
    # Keep session in sync if user edits manually
    st.session_state["code"] = code_text

    clicked = st.button("🔍  Analyze Code", type="primary", use_container_width=True)


# ── RIGHT: results ────────────────────────────────────────────────────
with right:
    st.markdown("#### 📊 Results")

    if not clicked:
        st.markdown("""
        <div style="text-align:center; color:#475569; padding:60px 0;">
            👈 Enter or upload code, then click<br><strong style="color:#60a5fa;">Analyze Code</strong>
        </div>
        """, unsafe_allow_html=True)

    elif not code_text.strip():
        st.warning("Please enter some code first!")

    else:
        # ── 1. Pattern-based scan (instant, no API) ─────────────────────
        analyzer = SecurityAnalyzer()
        findings = analyzer.analyze(code_text)
        score    = analyzer.calculate_score(findings)
        counts   = analyzer.severity_counts(findings)

        render_score(score)
        render_metrics(counts)

        # ── 2. Pattern findings ─────────────────────────────────────────
        if findings:
            st.markdown("##### 🔍 Pattern-Based Findings")
            for i, f in enumerate(findings, 1):
                render_finding(f, i)
        else:
            st.markdown("""
            <div class="verdict-pass">✅ Pattern scan: No issues detected</div>
            """, unsafe_allow_html=True)

        # ── 3. Gemini AI deep review ────────────────────────────────────
        st.markdown("##### 🤖 Gemini AI Deep Review")

        if use_ai:
            with st.spinner("Asking Gemini AI … (takes ~5 seconds)"):
                result = ai_review(code_text)

            if result["success"]:
                # Determine pass/fail from AI text
                verdict_text = result["content"].upper()
                if "VERDICT: PASS" in verdict_text:
                    st.markdown('<div class="verdict-pass">✅ AI Verdict: PASS — Code is secure</div>', unsafe_allow_html=True)
                else:
                    st.markdown('<div class="verdict-fail">🚨 AI Verdict: FAIL — Security issues found</div>', unsafe_allow_html=True)

                st.markdown(f'<div class="ai-box">{result["content"]}</div>', unsafe_allow_html=True)
            else:
                # Show the error message (missing key, network issue, etc.)
                st.warning(result["content"])
                st.info("The pattern-based scan above still ran successfully without AI.")
        else:
            st.info("AI analysis is disabled. Toggle 'Enable Gemini AI' in the sidebar to turn it on.")

        # ── 4. Download report ──────────────────────────────────────────
        report_lines = [
            "=" * 60,
            "  AI CODE SECURITY SCAN REPORT",
            "=" * 60,
            "",
            f"Security Score : {score}/100",
            f"Critical       : {counts['CRITICAL']}",
            f"High           : {counts['HIGH']}",
            f"Medium         : {counts['MEDIUM']}",
            f"Low            : {counts['LOW']}",
            "",
            "-" * 60,
            "PATTERN-BASED FINDINGS",
            "-" * 60,
        ]
        for i, f in enumerate(findings, 1):
            report_lines.append(f"\n#{i}  [{f['severity']}]  {f['title']}  —  Line {f['line']}  ({f['cwe']})")
            report_lines.append(f"    Code : {f['code']}")
            report_lines.append(f"    Why  : {f['explanation']}")
            report_lines.append(f"    Fix  : {f['fix']}")

        if use_ai and result.get("success"):
            report_lines.append("\n" + "-" * 60)
            report_lines.append("GEMINI AI ANALYSIS")
            report_lines.append("-" * 60)
            report_lines.append(result["content"])

        st.download_button(
            label="📥 Download Report",
            data="\n".join(report_lines),
            file_name="security_report.txt",
            mime="text/plain",
            use_container_width=True,
        )
