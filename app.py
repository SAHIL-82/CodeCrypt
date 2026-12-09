"""
app.py — CodeCrypt Dashboard.
Run with:  streamlit run app.py
"""

import os
import sys
import tempfile
import zipfile
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.file_scanner import scan_directory, read_file_safe
from scanner.crypto_detector import detect_crypto_in_file
from scanner.ast_detector import detect_crypto_ast
from analysis.risk_engine import analyze_risk
from analysis.recommendation_engine import get_recommendation, get_implementation_hint, get_replacement_code, project_main_language
from reports.report_generator import (
    generate_json_report,
    generate_csv_report,
    generate_html_report,
)
from database.db import save_scan, get_history

# ── Page Config ─────────────────────────────────────────────────────

st.set_page_config(
    page_title="CodeCrypt",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── CSS — Pure Black & White ────────────────────────────────────────

st.markdown("""
<style>
/* Uses local system fonts so the interface works offline. */

/* ── Reset everything to black ── */
:root {
    --black: #000000;
    --card: #0a0a0a;
    --card-border: #1a1a1a;
    --card-hover: #111111;
    --white: #ffffff;
    --gray: #888888;
    --dim: #555555;
    --faint: #222222;
    --high: #ef4444;
    --high-bg: rgba(239,68,68,0.1);
    --low: #22c55e;
    --low-bg: rgba(34,197,94,0.1);
    --review: #888888;
    --review-bg: rgba(136,136,136,0.1);
}

html, body, [data-testid="stAppViewContainer"], [data-testid="stApp"] {
    background-color: var(--black) !important;
    color: var(--white) !important;
    font-family: 'Inter', -apple-system, sans-serif !important;
}

[data-testid="stHeader"] {
    background-color: var(--black) !important;
}

.block-container {
    max-width: 1120px !important;
    padding-top: 2.5rem !important;
    padding-bottom: 3rem !important;
}

/* Give the landing screen the narrower centered composition shown in the reference. */
.block-container:has(.action-card) {
    max-width: 860px !important;
    padding-top: clamp(5rem, 29vh, 15rem) !important;
}

/* Keep the left navigation close to the reference layout. */
section[data-testid="stSidebar"] {
    width: 286px !important;
    min-width: 286px !important;
    max-width: 286px !important;
}

[data-testid="stMain"] {
    background: #050505 !important;
}

/* Hide Streamlit's empty top chrome and footer for a cleaner application feel. */
[data-testid="stHeader"] { background: #050505 !important; }
#MainMenu, footer { visibility: hidden; }


/* ── Sidebar ── */
[data-testid="stSidebar"] {
    background-color: var(--black) !important;
    border-right: 1px solid var(--faint) !important;
}

[data-testid="stSidebar"] [data-testid="stSidebarContent"] {
    padding-top: 1.5rem !important;
}

section[data-testid="stSidebar"] .stRadio > label {
    display: none !important;
}

section[data-testid="stSidebar"] .stRadio > div > label {
    background: transparent !important;
    border-radius: 11px !important;
    padding: 0.72rem 0.85rem !important;
    margin-bottom: 0.22rem !important;
    color: #e5e5e5 !important;
    font-size: 0.94rem !important;
    font-weight: 500 !important;
    transition: all 0.15s ease !important;
}

section[data-testid="stSidebar"] .stRadio > div > label p {
    font-size: 0.94rem !important;
}

section[data-testid="stSidebar"] .stRadio > div > label img,
section[data-testid="stSidebar"] .stRadio > div > label [data-testid="stMarkdownContainer"] {
    filter: grayscale(1);
}

section[data-testid="stSidebar"] .stRadio > div > label:hover {
    background: var(--faint) !important;
    color: var(--white) !important;
}

section[data-testid="stSidebar"] .stRadio > div > label[data-checked="true"],
section[data-testid="stSidebar"] .stRadio > div [aria-checked="true"] ~ div,
section[data-testid="stSidebar"] .stRadio > div > label:has(input:checked) {
    background: #242424 !important;
    color: var(--white) !important;
    font-weight: 600 !important;
}

/* ── Main landing title ── */
.app-title {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif !important;
    font-size: clamp(2.25rem, 3vw, 3.1rem);
    font-weight: 750;
    font-style: normal;
    color: var(--white);
    text-align: center;
    margin: 0 auto 0.55rem auto;
    letter-spacing: -0.035em;
    line-height: 1.15;
}

.app-subtitle {
    text-align: center;
    color: #a7a7a7;
    font-size: clamp(1rem, 1.3vw, 1.25rem);
    font-weight: 400;
    line-height: 1.5;
    max-width: 650px;
    margin: 0 auto 2.6rem auto;
}

/* ── Action cards ── */
.action-cards {
    display: flex;
    gap: 1.4rem;
    justify-content: center;
    margin: 2.1rem auto 1.5rem auto;
    max-width: 820px;
}

.action-card {
    min-height: 220px;
    box-sizing: border-box;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    background: linear-gradient(145deg, #0c0c0c, #080808);
    border: 1px solid #303030;
    border-radius: 21px;
    padding: 2rem 1.25rem;
    text-align: center;
    cursor: pointer;
    transition: border-color 0.2s ease, background 0.2s ease, transform 0.2s ease;
}

.action-card:hover,
div[data-testid="column"]:has(.action-card):has(button:hover) .action-card {
    border-color: #555;
    background: #101010;
    transform: translateY(-1px);
}

.action-card-icon {
    width: 44px;
    height: 44px;
    margin-bottom: 1rem;
    color: #f5f5f5;
}

.action-card-icon svg {
    display: block;
    width: 44px;
    height: 44px;
    stroke: currentColor;
}

.action-card-title {
    font-size: 1.12rem;
    line-height: 1.4;
    font-weight: 650;
    color: var(--white);
    margin-bottom: 0.45rem;
}

.action-card-desc {
    font-size: 0.9rem;
    line-height: 1.45;
    color: #a2a2a2;
}

/* Turn the native Streamlit buttons into transparent click targets over the cards.
   Native buttons preserve Streamlit's session-state behaviour; no JavaScript/API is needed. */
div[data-testid="column"]:has(.action-card) {
    position: relative !important;
    min-height: 226px !important;
}

div[data-testid="column"]:has(.action-card) div[data-testid="stButton"] {
    position: absolute !important;
    top: 0 !important;
    left: 0 !important;
    width: 100% !important;
    height: 222px !important;
    margin: 0 !important;
    z-index: 10 !important;
}

div[data-testid="column"]:has(.action-card) div[data-testid="stButton"] button {
    width: 100% !important;
    height: 222px !important;
    min-height: 222px !important;
    opacity: 0.001 !important;
    color: transparent !important;
    background: transparent !important;
    border: 0 !important;
    box-shadow: none !important;
    padding: 0 !important;
    cursor: pointer !important;
}

div[data-testid="column"]:has(.action-card) div[data-testid="stButton"] button:focus-visible {
    opacity: 1 !important;
    color: #fff !important;
    background: rgba(255,255,255,0.06) !important;
    outline: 2px solid #aaa !important;
}

/* ── Response Card (chat-like) ── */
.response-card {
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 14px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 0.85rem;
    animation: fadeIn 0.3s ease;
}

.response-card:hover {
    border-color: #2a2a2a;
}

.response-header {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.6rem;
}

.response-icon {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 14px;
    flex-shrink: 0;
}

.response-title {
    font-weight: 600;
    font-size: 0.88rem;
    color: var(--white);
}

.response-time {
    font-size: 0.65rem;
    color: var(--dim);
    margin-left: auto;
}

.response-body {
    color: var(--gray);
    font-size: 0.82rem;
    line-height: 1.65;
}

/* ── Metrics Row ── */
.metrics-row {
    display: flex;
    gap: 0.6rem;
    margin: 1.2rem 0;
}

.m-card {
    flex: 1;
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 10px;
    padding: 0.7rem 0.85rem;
    text-align: center;
}

.m-card .m-label {
    font-size: 0.6rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--dim);
    margin-bottom: 0.2rem;
}

.m-card .m-val {
    font-size: 1.35rem;
    font-weight: 700;
    color: var(--white);
}

.m-card.high .m-val { color: var(--high); }
.m-card.low .m-val { color: var(--low); }
.m-card.review .m-val { color: var(--review); }

/* ── Finding Row ── */
.finding {
    background: var(--card);
    border: 1px solid var(--card-border);
    border-radius: 10px;
    padding: 0.85rem 1.1rem;
    margin-bottom: 0.5rem;
    transition: background 0.15s;
}

.finding:hover {
    background: var(--card-hover);
}

.finding-top {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
}

.finding .algo {
    font-weight: 600;
    font-size: 0.88rem;
    color: var(--white);
}

.badge {
    display: inline-block;
    padding: 0.1rem 0.5rem;
    border-radius: 5px;
    font-size: 0.65rem;
    font-weight: 700;
    letter-spacing: 0.03em;
}

.badge.high { background: var(--high-bg); color: var(--high); }
.badge.low { background: var(--low-bg); color: var(--low); }
.badge.review { background: var(--review-bg); color: var(--review); }

.finding .file-ref {
    margin-left: auto;
    font-size: 0.7rem;
    color: var(--dim);
    font-family: 'SF Mono', 'Fira Code', Consolas, monospace;
}

.finding .detail {
    font-size: 0.75rem;
    color: var(--gray);
    margin-top: 0.35rem;
    line-height: 1.5;
}

.finding .reason {
    font-size: 0.75rem;
    color: var(--dim);
    margin-top: 0.25rem;
}

.rec-box {
    margin-top: 0.5rem;
    padding: 0.55rem 0.75rem;
    background: var(--faint);
    border-radius: 8px;
    border-left: 2px solid var(--gray);
}

.rec-box .rec-label {
    font-size: 0.6rem;
    color: var(--dim);
    font-weight: 600;
    text-transform: uppercase;
    margin-bottom: 0.15rem;
}

.rec-box .rec-text {
    font-size: 0.78rem;
    color: var(--gray);
}

/* ── Sidebar brand ── */
.sb-brand {
    padding: 0 0.5rem 1.3rem;
    border-bottom: 1px solid #222;
    margin-bottom: 1rem;
}

.sb-name {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif !important;
    font-size: 1.28rem;
    font-weight: 750;
    font-style: normal;
    letter-spacing: -0.025em;
    color: var(--white);
}

.sb-tag {
    font-size: 0.83rem;
    color: #a0a0a0;
    margin-top: 0.25rem;
}

/* ── Buttons ── */
.stButton > button {
    background: var(--white) !important;
    color: var(--black) !important;
    border: none !important;
    border-radius: 8px !important;
    padding: 0.45rem 1.4rem !important;
    font-weight: 600 !important;
    font-size: 0.8rem !important;
    transition: all 0.15s !important;
}

.stButton > button:hover {
    background: #e0e0e0 !important;
    transform: translateY(-1px) !important;
}

/* ── Inputs ── */
.stTextInput > div > div > input {
    background: var(--card) !important;
    border: 1px solid var(--card-border) !important;
    border-radius: 8px !important;
    color: var(--white) !important;
    font-family: 'SF Mono', 'Fira Code', Consolas, monospace !important;
    font-size: 0.8rem !important;
}

[data-testid="stFileUploader"] {
    border: 1px dashed var(--card-border) !important;
    border-radius: 10px !important;
}

.stDataFrame { border-radius: 10px !important; overflow: hidden; }

/* ── Divider ── */
.divider { border: none; border-top: 1px solid var(--faint); margin: 1.5rem 0; }

/* ── Footer ── */
.footer {
    text-align: center;
    color: var(--dim);
    font-size: 0.65rem;
    padding: 2.5rem 0 1rem;
    margin-top: 2rem;
}

@keyframes fadeIn {
    from { opacity: 0; transform: translateY(8px); }
    to { opacity: 1; transform: translateY(0); }
}

@media (max-width: 760px) {
    .block-container { padding-top: 3rem !important; }
    .action-card { min-height: 190px; padding: 1.5rem 0.75rem; }
    div[data-testid="column"]:has(.action-card) { min-height: 196px !important; }
    div[data-testid="column"]:has(.action-card) div[data-testid="stButton"],
    div[data-testid="column"]:has(.action-card) div[data-testid="stButton"] button {
        height: 190px !important; min-height: 190px !important;
    }
}
</style>
""", unsafe_allow_html=True)


# ── Session State ───────────────────────────────────────────────────

if "scan_result" not in st.session_state:
    st.session_state.scan_result = None
if "show_path_input" not in st.session_state:
    st.session_state.show_path_input = False
if "show_upload" not in st.session_state:
    st.session_state.show_upload = False

# ── Sidebar ─────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("""
    <div class="sb-brand">
        <div class="sb-name">CodeCrypt</div>
        <div class="sb-tag">Cryptographic Risk Analyzer</div>
    </div>
    """, unsafe_allow_html=True)

    page = st.radio(
        "nav",
        [
            "New Scan",
            "Inventory",
            "Risk Analysis",
            "PQC Recommendations",
            "CBOM Report",
            "Export Reports",
            "Scan History",
        ],
        label_visibility="collapsed",
    )

    st.markdown("---")
    st.markdown(
        '<div style="font-size:0.6rem;color:#444;padding:0 0.5rem;">'
        'BMSIT&M · Sem 5 CSE<br>SIH 2026 · SIH26164</div>',
        unsafe_allow_html=True,
    )

    light_mode = st.toggle("☀️ Day mode", key="light_mode",
                           help="Switch between night (dark) and day (light) theme")

LIGHT_CSS = """
<style>
:root {
    --black: #f6f7f9; --card: #ffffff; --card-border: #e2e4e9; --card-hover: #f0f2f5;
    --white: #111827; --gray: #4b5563; --dim: #6b7280; --faint: #e5e7eb;
    --high-bg: rgba(239,68,68,0.12); --low-bg: rgba(34,197,94,0.14); --review-bg: rgba(107,114,128,0.14);
}
html, body, [data-testid="stApp"], [data-testid="stAppViewContainer"], [data-testid="stMain"],
[data-testid="stHeader"] { background: #f6f7f9 !important; color: #111827 !important; }
[data-testid="stSidebar"], section[data-testid="stSidebar"] { background: #ffffff !important; border-right: 1px solid #e2e4e9 !important; }
[data-testid="stMarkdownContainer"], [data-testid="stMarkdownContainer"] p, .stRadio label, .stRadio p,
[data-testid="stWidgetLabel"], [data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"],
h1, h2, h3, h4, label, span { color: #111827; }
.stRadio > div > label, section[data-testid="stSidebar"] .stRadio > div > label { color: #1f2937 !important; }
section[data-testid="stSidebar"] .stRadio > div > label:hover { background: #eef0f3 !important; }
section[data-testid="stSidebar"] .stRadio > div > label[data-checked="true"],
section[data-testid="stSidebar"] .stRadio > div > label:has(input:checked) { background: #e3e6ec !important; color: #111827 !important; }
.sb-brand { border-bottom: 1px solid #e2e4e9 !important; }
.sb-tag, .app-subtitle, .action-card-desc { color: #6b7280 !important; }
.action-card { background: linear-gradient(145deg, #ffffff, #f3f4f6) !important; border: 1px solid #d5d8de !important; }
div[data-testid="column"]:has(.action-card):has(button:hover) .action-card { border-color: #9ca3af !important; background: #ffffff !important; }
.action-card-icon { color: #1f2937 !important; }
.response-card:hover { border-color: #c9ccd3 !important; }
.rec-box { background: #eef0f4 !important; }
.rec-text { color: #4b5563 !important; }
.stButton > button { background: #111827 !important; color: #ffffff !important; }
.stButton > button:hover { background: #374151 !important; }
.stButton button, .stButton button *, .stDownloadButton button, .stDownloadButton button *,
[data-testid="stBaseButton-secondary"], [data-testid="stBaseButton-secondary"] *,
[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primary"] * { color: #ffffff !important; }
.stDownloadButton button { background: #111827 !important; border: none !important; }
.stTextInput > div > div > input { background: #ffffff !important; color: #111827 !important; }
[data-testid="stFileUploader"] section, [data-testid="stFileUploaderDropzone"] { background: #ffffff !important; color: #111827 !important; border: 1px dashed #c9ccd3 !important; }
[data-testid="stFileUploader"] small, [data-testid="stFileUploader"] span { color: #4b5563 !important; }
[data-testid="stFileUploader"] button { background: #111827 !important; color: #ffffff !important; }
[data-testid="stCode"], [data-testid="stCode"] pre, .stCodeBlock pre { background: #f0f2f5 !important; }
[data-testid="stCode"] code, .stCodeBlock code { color: #111827 !important; }
[data-testid="stDataFrame"] { filter: invert(0.92) hue-rotate(180deg); }
[data-testid="stExpander"], [data-testid="stAlert"] { background: #ffffff !important; }
pre, code { color: #111827; }
.badge.high { color: #dc2626 !important; } .badge.low { color: #16a34a !important; }
</style>
"""
if light_mode:
    st.markdown(LIGHT_CSS, unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════
# CORE LOGIC
# ══════════════════════════════════════════════════════════════════════

def run_scan(project_path):
    project_name = os.path.basename(os.path.abspath(project_path))
    all_assets = []
    files_scanned = 0
    progress = st.progress(0, text="Scanning...")
    file_list = list(scan_directory(project_path))
    total = len(file_list)

    for idx, (abs_path, rel_path) in enumerate(file_list):
        content = read_file_safe(abs_path)
        if content is None:
            continue
        files_scanned += 1
        regex_f = detect_crypto_in_file(rel_path, content)
        ast_f = detect_crypto_ast(rel_path, content)
        ast_idx = {(f["line"], f["algorithm"]): f for f in ast_f}
        merged = list(ast_f)
        for rf in regex_f:
            if (rf["line"], rf["algorithm"]) not in ast_idx:
                merged.append(rf)
        all_assets.extend(merged)
        progress.progress((idx + 1) / max(total, 1), text=f"Scanning: {rel_path}")

    project_lang = project_main_language([r for _, r in file_list])
    for a in all_assets:
        a["project_language"] = project_lang
        risk = analyze_risk(a)
        a["risk_level"] = risk["risk_level"]
        a["risk_reason"] = risk["risk_reason"]
        rec = get_recommendation(a)
        a["recommendation"] = rec["migration_note"]
        a["pqc_alternative"] = rec["recommended"]
        a["pqc_standard"] = rec.get("standard")
        a["implementation"] = get_implementation_hint(a, rec) or ""
        code = get_replacement_code(a, rec)
        a["code_lang"], a["replacement_code"] = code if code else ("", "")

    progress.empty()
    result = {
        "project_name": project_name,
        "scan_timestamp": datetime.now().isoformat(),
        "files_scanned": files_scanned,
        "assets": all_assets,
    }
    save_scan(result)
    return result


def handle_zip(uploaded):
    tmp = tempfile.mkdtemp(prefix="qss_")
    zpath = os.path.join(tmp, uploaded.name)
    with open(zpath, "wb") as f:
        f.write(uploaded.getbuffer())
    if zipfile.is_zipfile(zpath):
        edir = os.path.join(tmp, "project")
        with zipfile.ZipFile(zpath, "r") as zf:
            zf.extractall(edir)
        contents = os.listdir(edir)
        if len(contents) == 1 and os.path.isdir(os.path.join(edir, contents[0])):
            return os.path.join(edir, contents[0])
        return edir
    return None


# ══════════════════════════════════════════════════════════════════════
# RENDERERS
# ══════════════════════════════════════════════════════════════════════

def render_metrics(result):
    assets = result["assets"]
    h = sum(1 for a in assets if a.get("risk_level") == "HIGH")
    l = sum(1 for a in assets if a.get("risk_level") == "LOW")
    r = sum(1 for a in assets if a.get("risk_level") == "REVIEW")
    st.markdown(f"""
    <div class="metrics-row">
        <div class="m-card"><div class="m-label">Files</div><div class="m-val">{result['files_scanned']}</div></div>
        <div class="m-card"><div class="m-label">Assets</div><div class="m-val">{len(assets)}</div></div>
        <div class="m-card high"><div class="m-label">High</div><div class="m-val">{h}</div></div>
        <div class="m-card low"><div class="m-label">Low</div><div class="m-val">{l}</div></div>
        <div class="m-card review"><div class="m-label">Review</div><div class="m-val">{r}</div></div>
    </div>
    """, unsafe_allow_html=True)
    return h, l, r


def render_donut(h, l, r):
    fig = go.Figure(data=[go.Pie(
        labels=["HIGH", "LOW", "REVIEW"], values=[h, l, r], hole=0.6,
        marker=dict(colors=["#ef4444", "#22c55e", "#555555"]),
        textinfo="label+percent", textfont=dict(size=11, color="white"),
    )])
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#888"), margin=dict(l=10, r=10, t=10, b=10),
        height=260, showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True)


def render_finding(a, show_rec=False):
    rl = a.get("risk_level", "REVIEW").lower()
    conf = a.get("confidence", "low")
    usage = a.get("usage", "unknown") or "unknown"
    uflag = "known" if a.get("usage_known") else "unknown"
    rec_html = ""
    if show_rec and a.get("pqc_alternative"):
        std = f" · {a['pqc_standard']}" if a.get("pqc_standard") else ""
        impl = a.get("implementation")
        impl_html = (f'<div class="rec-text" style="margin-top:4px;"><strong>How to implement:</strong> {impl}</div>'
                     if impl else "")
        rec_html = f"""
        <div class="rec-box">
            <div class="rec-label">Recommendation</div>
            <div class="rec-text"><strong>{a['pqc_alternative']}</strong>{std}</div>
            <div class="rec-text" style="color:#444;margin-top:2px;">{a.get('recommendation','')}</div>
            {impl_html}
        </div>"""

    finding_html = f"""
    <div class="finding">
        <div class="finding-top">
            <span class="algo">{a['algorithm']}</span>
            <span class="badge {rl}">{a.get('risk_level','')}</span>
            <span style="font-size:0.65rem;color:var(--dim);">{conf} conf.</span>
            <span class="file-ref">{a['file']}:{a['line']}</span>
        </div>
        <div class="detail">{a.get('category','')} · usage: {usage} ({uflag}) · {a.get('detection_method','')}</div>
        <div class="reason">{a.get('risk_reason','')}</div>
        {rec_html}
    </div>
    """
    # Drop indentation/blank lines: 4+ leading spaces would make markdown render this as code
    st.markdown("\n".join(l.strip() for l in finding_html.splitlines() if l.strip()),
                unsafe_allow_html=True)
    if show_rec and a.get("replacement_code"):
        st.code(a["replacement_code"], language=a.get("code_lang") or None)


# ══════════════════════════════════════════════════════════════════════
# PAGES
# ══════════════════════════════════════════════════════════════════════

if page == "New Scan":
    st.markdown("""
    <div class="app-title">CodeCrypt</div>
    <div class="app-subtitle">Source-Code Cryptography Scanner & Post-Quantum Migration Advisor</div>
    """, unsafe_allow_html=True)

    # Action cards — two buttons side by side
    col1, col2 = st.columns(2, gap="large")

    with col1:
        st.markdown("""
        <div class="action-card">
            <div class="action-card-icon"><svg viewBox="0 0 48 48" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 13.5A4.5 4.5 0 0 1 8.5 9H19l5 5h15.5A4.5 4.5 0 0 1 44 18.5v18a4.5 4.5 0 0 1-4.5 4.5h-31A4.5 4.5 0 0 1 4 36.5z"/></svg></div>
            <div class="action-card-title">Sample Run</div>
            <div class="action-card-desc">Run the bundled sample project</div>
        </div>
        """, unsafe_allow_html=True)
        scan_path_btn = st.button("Run Sample", key="btn_scan_path", use_container_width=True)

    with col2:
        st.markdown("""
        <div class="action-card">
            <div class="action-card-icon"><svg viewBox="0 0 48 48" fill="none" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M24 31V5M14 15l10-10 10 10"/><path d="M8 29v10a4 4 0 0 0 4 4h24a4 4 0 0 0 4-4V29"/></svg></div>
            <div class="action-card-title">Upload ZIP</div>
            <div class="action-card-desc">Upload a ZIP file containing your project</div>
        </div>
        """, unsafe_allow_html=True)
        upload_btn = st.button("Upload File", key="btn_upload", use_container_width=True)

    sample_run = False
    if scan_path_btn:
        st.session_state.show_path_input = False
        st.session_state.show_upload = False
        sample_run = True
    if upload_btn:
        st.session_state.show_upload = True
        st.session_state.show_path_input = False

    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    scan_target = None
    if sample_run:
        scan_target = os.path.join(os.path.dirname(__file__), "sample_project")

    # ── Folder path input ──
    if st.session_state.show_path_input:
        st.markdown("""
        <div class="response-card">
            <div class="response-header">
                <div class="response-icon">📂</div>
                <div class="response-title">Enter project folder path</div>
            </div>
        </div>
        """, unsafe_allow_html=True)
        default = os.path.join(os.path.dirname(__file__), "sample_project")
        path = st.text_input("Path", value=default, label_visibility="collapsed",
                             placeholder="Enter absolute path...")
        if st.button("🔍  Scan Project", key="do_scan_path"):
            if os.path.isdir(path):
                scan_target = path
            else:
                st.error("Directory not found.")

    # ── ZIP upload ──
    if st.session_state.show_upload:
        st.markdown("""
        <div class="response-card">
            <div class="response-header">
                <div class="response-icon">📤</div>
                <div class="response-title">Upload a ZIP file</div>
            </div>
        </div>
        """, unsafe_allow_html=True)
        uploaded = st.file_uploader("Upload", type=["zip"], label_visibility="collapsed")
        if uploaded and st.button("🔍  Scan Uploaded Project", key="do_scan_zip"):
            extracted = handle_zip(uploaded)
            if extracted:
                scan_target = extracted
            else:
                st.error("Could not extract ZIP.")

    # ── Run scan ──
    if scan_target:
        result = run_scan(scan_target)
        st.session_state.scan_result = result

    # ── Results ──
    if st.session_state.scan_result:
        result = st.session_state.scan_result
        assets = result["assets"]

        st.markdown(f"""
        <div class="response-card">
            <div class="response-header">
                <div class="response-icon">🔐</div>
                <div class="response-title">Scan Complete — {result['project_name']}</div>
                <div class="response-time">{result['scan_timestamp'][:19]}</div>
            </div>
            <div class="response-body">
                Scanned <strong>{result['files_scanned']}</strong> files and discovered
                <strong>{len(assets)}</strong> cryptographic assets.
            </div>
        </div>
        """, unsafe_allow_html=True)

        h, l, r = render_metrics(result)
        if assets:
            render_donut(h, l, r)

        high_assets = [a for a in assets if a.get("risk_level") == "HIGH"]
        if high_assets:
            st.markdown(f"""
            <div class="response-card">
                <div class="response-header">
                    <div class="response-icon" style="color:var(--high);">⚠</div>
                    <div class="response-title">{len(high_assets)} High-Risk Findings</div>
                </div>
                <div class="response-body">
                    These are vulnerable to quantum attacks or classically broken.
                </div>
            </div>
            """, unsafe_allow_html=True)
            for a in high_assets[:6]:
                render_finding(a, show_rec=True)
            if len(high_assets) > 6:
                st.caption(f"... and {len(high_assets) - 6} more → see Risk Analysis")


elif page == "Inventory":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">Cryptographic Inventory</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">All discovered cryptographic assets</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first from New Scan.</div></div>', unsafe_allow_html=True)
    else:
        assets = st.session_state.scan_result["assets"]
        if not assets:
            st.info("No assets found.")
        else:
            c1, c2, c3 = st.columns(3)
            with c1:
                rf = st.multiselect("Risk", ["HIGH","LOW","REVIEW"], default=["HIGH","LOW","REVIEW"])
            with c2:
                cf = st.multiselect("Confidence", ["high","low"], default=["high","low"])
            with c3:
                cats = sorted(set(a.get("category","") for a in assets))
                catf = st.multiselect("Category", cats, default=cats)

            filtered = [a for a in assets if a.get("risk_level") in rf and a.get("confidence") in cf and a.get("category") in catf]
            st.caption(f"{len(filtered)} of {len(assets)} assets")
            df = pd.DataFrame(filtered)
            cols = [c for c in ["file","line","algorithm","key_size","category","usage","usage_known","confidence","detection_method","risk_level"] if c in df.columns]
            st.dataframe(df[cols], use_container_width=True, hide_index=True)


elif page == "Risk Analysis":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">Risk Analysis</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">Quantum risk based on Shor\'s and Grover\'s algorithms</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        assets = st.session_state.scan_result["assets"]
        h, l, r = render_metrics(st.session_state.scan_result)

        if assets:
            df = pd.DataFrame(assets)
            ra = df.groupby(["algorithm","risk_level"]).size().reset_index(name="count")
            fig = go.Figure()
            for rl, color in [("HIGH","#ef4444"),("LOW","#22c55e"),("REVIEW","#555")]:
                d = ra[ra["risk_level"]==rl]
                if not d.empty:
                    fig.add_trace(go.Bar(x=d["algorithm"], y=d["count"], name=rl, marker_color=color))
            fig.update_layout(
                barmode="stack", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#888",size=10), xaxis=dict(gridcolor="#1a1a1a"),
                yaxis=dict(gridcolor="#1a1a1a"), margin=dict(l=20,r=20,t=20,b=20),
                height=280, legend=dict(title=""),
            )
            st.plotly_chart(fig, use_container_width=True)

        for rl in ["HIGH","REVIEW","LOW"]:
            la = [a for a in assets if a.get("risk_level")==rl]
            if not la:
                continue
            icon = {"HIGH":"🔴","REVIEW":"⚪","LOW":"🟢"}[rl]
            st.markdown(f"""
            <div class="response-card">
                <div class="response-header">
                    <div class="response-icon">{icon}</div>
                    <div class="response-title">{rl} — {len(la)} findings</div>
                </div>
            </div>
            """, unsafe_allow_html=True)
            for a in la:
                render_finding(a)


elif page == "PQC Recommendations":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">PQC Recommendations</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">Usage-aware post-quantum migration guidance</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        act = [a for a in st.session_state.scan_result["assets"] if a.get("risk_level") in ("HIGH","REVIEW")]
        if not act:
            st.markdown('<div class="response-card"><div class="response-body">✅ No findings require action.</div></div>', unsafe_allow_html=True)
        else:
            st.markdown(f"""
            <div class="response-card">
                <div class="response-header">
                    <div class="response-icon">📋</div>
                    <div class="response-title">{len(act)} findings need attention</div>
                </div>
                <div class="response-body">Recommendations depend on detected usage. Unknown usage → manual review.</div>
            </div>
            """, unsafe_allow_html=True)
            for a in act:
                render_finding(a, show_rec=True)


elif page == "CBOM Report":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">CBOM Report</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">Cryptographic Bill of Materials</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        result = st.session_state.scan_result
        assets = result["assets"]
        h = sum(1 for a in assets if a.get("risk_level")=="HIGH")
        l = sum(1 for a in assets if a.get("risk_level")=="LOW")
        r = sum(1 for a in assets if a.get("risk_level")=="REVIEW")
        st.markdown(f"""
        <div class="response-card">
            <div class="response-header">
                <div class="response-icon">📊</div>
                <div class="response-title">{result['project_name']}</div>
                <div class="response-time">{result['scan_timestamp'][:19]}</div>
            </div>
            <div class="response-body">
                <table style="width:100%;font-size:0.8rem;margin-top:0.4rem;">
                    <tr><td style="color:var(--dim);padding:0.25rem 0;">Files</td><td>{result['files_scanned']}</td></tr>
                    <tr><td style="color:var(--dim);padding:0.25rem 0;">Assets</td><td>{len(assets)}</td></tr>
                    <tr><td style="color:var(--dim);padding:0.25rem 0;"><span class="badge high">HIGH</span></td><td>{h}</td></tr>
                    <tr><td style="color:var(--dim);padding:0.25rem 0;"><span class="badge low">LOW</span></td><td>{l}</td></tr>
                    <tr><td style="color:var(--dim);padding:0.25rem 0;"><span class="badge review">REVIEW</span></td><td>{r}</td></tr>
                </table>
            </div>
        </div>
        """, unsafe_allow_html=True)
        for cat in sorted(set(a.get("category","") for a in assets)):
            ca = [a for a in assets if a.get("category")==cat]
            st.markdown(f'<div class="response-card"><div class="response-header"><div class="response-icon">📁</div><div class="response-title">{cat} ({len(ca)})</div></div></div>', unsafe_allow_html=True)
            for a in ca:
                render_finding(a, show_rec=True)


elif page == "Export Reports":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">Export Reports</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">Download in JSON, CSV, or HTML</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        result = st.session_state.scan_result
        odir = os.path.join(os.path.dirname(__file__), "reports_output")
        c1, c2, c3 = st.columns(3)
        with c1:
            if st.button("📄 JSON", use_container_width=True):
                p = generate_json_report(result, odir)
                with open(p) as f:
                    st.download_button("⬇ Download", f.read(), file_name=os.path.basename(p), mime="application/json")
        with c2:
            if st.button("📊 CSV", use_container_width=True):
                p = generate_csv_report(result, odir)
                with open(p) as f:
                    st.download_button("⬇ Download", f.read(), file_name=os.path.basename(p), mime="text/csv")
        with c3:
            if st.button("🌐 HTML", use_container_width=True):
                p = generate_html_report(result, odir)
                with open(p) as f:
                    st.download_button("⬇ Download", f.read(), file_name=os.path.basename(p), mime="text/html")


elif page == "Scan History":
    st.markdown('<div class="app-title" style="font-size:1.8rem;">Scan History</div>', unsafe_allow_html=True)
    st.markdown('<div class="app-subtitle">Previous scans</div>', unsafe_allow_html=True)
    st.markdown('<hr class="divider">', unsafe_allow_html=True)

    history = get_history()
    if not history:
        st.markdown('<div class="response-card"><div class="response-body">No scans yet.</div></div>', unsafe_allow_html=True)
    else:
        for h in history:
            st.markdown(f"""
            <div class="finding">
                <div class="finding-top">
                    <span class="algo">{h.get('project_name','')}</span>
                    <span style="font-size:0.65rem;color:var(--dim);">{h.get('scan_date','')[:19]}</span>
                </div>
                <div class="detail">
                    {h.get('files_scanned',0)} files · {h.get('total_assets',0)} assets ·
                    <span style="color:var(--high);">{h.get('high_risk',0)} HIGH</span> ·
                    <span style="color:var(--low);">{h.get('low_risk',0)} LOW</span> ·
                    <span style="color:var(--review);">{h.get('review_risk',0)} REVIEW</span>
                </div>
            </div>
            """, unsafe_allow_html=True)


st.markdown('<div class="footer">CodeCrypt · BMSIT&M · SIH 2026 · SIH26164</div>', unsafe_allow_html=True)
