"""
app.py — CodeCrypt Dashboard.
Run with:  streamlit run app.py
"""

import base64
import glob
import io
import os
import sys
import tempfile
import zipfile
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from PIL import Image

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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

PAGES = ["New Scan", "Inventory", "Risk Analysis", "PQC Recommendations",
         "CBOM Report", "Export Reports", "Scan History"]

RISK_COLORS = {"HIGH": "#EF4444", "LOW": "#22C55E", "REVIEW": "#CFD5DE"}

# ── Page Config ─────────────────────────────────────────────────────

st.set_page_config(
    page_title="CodeCrypt",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ══════════════════════════════════════════════════════════════════════
# STYLES
# ══════════════════════════════════════════════════════════════════════

FONT_IMPORT = (
    "@import url('https://fonts.googleapis.com/css2?"
    "family=Bodoni+Moda:opsz,wght@6..96,400;6..96,500;6..96,600&"
    "family=Kulim+Park:wght@300;400;600;700&"
    "family=Playfair+Display:wght@400;500;600&display=swap');"
)

BASE_CSS = """
:root {
    --navy: #141F2E; --navy-2: #1B2A3E; --steel: #526A88; --steel-line: rgba(82,106,136,0.35);
    --mist: #CFD5DE; --white: #FFFFFF; --ink: #090D12; --muted: #8FA3BC;
    --card-line: rgba(207,213,222,0.14);
    --high: #EF4444; --high-bg: rgba(239,68,68,0.16);
    --low: #22C55E; --low-bg: rgba(34,197,94,0.16);
    --review: #CFD5DE; --review-bg: rgba(207,213,222,0.14);
    --serif: 'JOANE', 'Bodoni Moda', 'Playfair Display', Georgia, serif;
    --sans: 'Kulim Park', -apple-system, BlinkMacSystemFont, sans-serif;
    --mono: 'SF Mono', 'Fira Code', Consolas, monospace;
}

/* ── Remove Streamlit chrome and sidebar ── */
section[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"],
[data-testid="stExpandSidebarButton"], [data-testid="stHeader"], [data-testid="stToolbar"],
[data-testid="stAppDeployButton"], [data-testid="stDecoration"], #MainMenu, footer {
    display: none !important;
}

/* ── Canvas and type ── */
[data-testid="stApp"] { background: linear-gradient(180deg, #121C2A 0%, #182638 100%); color: var(--white); }
[data-testid="stApp"], [data-testid="stApp"] p, [data-testid="stApp"] label, [data-testid="stApp"] button,
[data-testid="stApp"] input, [data-testid="stApp"] table { font-family: var(--sans); }
[data-testid="stCode"] code, pre, code { font-family: var(--mono) !important; }
[data-testid="stCode"] pre { background: var(--ink) !important; border: 1px solid var(--steel-line); }

/* ── Top navigation: flat, borderless, no container box ── */
[data-testid="stLayoutWrapper"]:has(> .st-key-topnav) {
    position: fixed; top: 0; left: 0; right: 0; z-index: 1000; width: 100%;
}
.st-key-topnav {
    display: flex !important; flex-direction: row !important; flex-wrap: wrap !important;
    align-items: center !important; justify-content: center; column-gap: 1.5rem !important; row-gap: 0.2rem !important;
    padding: 1rem clamp(1rem, 2.6vw, 2.5rem) 1.5rem;
    background: linear-gradient(180deg, rgba(14,22,34,0.94) 0%, rgba(14,22,34,0.78) 62%, rgba(14,22,34,0) 100%);
}
.st-key-topnav > div { width: auto !important; flex: 0 0 auto !important; }
.st-key-topnav > div:first-child { position: absolute; left: clamp(1rem, 2.6vw, 2.5rem); top: 1.05rem; }
.st-key-topnav [data-testid="stMarkdownContainer"] { margin: 0 !important; }
.brand { color: var(--white);
    font-family: var(--serif); font-size: 1.3rem; line-height: 1; white-space: nowrap; }
.st-key-topnav button {
    background: transparent !important; border: 0 !important;
    border-radius: 0 !important; box-shadow: none !important; padding: 0.3rem 0 !important; min-height: 0 !important;
    color: var(--mist) !important;
}
.st-key-topnav button p {
    font-size: 0.68rem !important; text-transform: uppercase; letter-spacing: 0.08em; white-space: nowrap;
    text-shadow: 0 1px 8px rgba(9,13,18,0.9);
    position: relative; transition: transform 0.15s;
}
.st-key-topnav button:hover p, .st-key-topnav button:focus-visible p { transform: scale(1.14); }
.st-key-topnav button:hover { color: var(--white) !important; }
.st-key-topnav button:focus-visible { outline: 2px solid var(--white) !important; outline-offset: 3px; }

/* ── Headings ── */
.page-title { font-family: var(--serif); font-size: clamp(2rem, 3.4vw, 2.9rem); line-height: 1.15; color: var(--white); }
.page-sub { color: var(--mist); font-size: 1rem; margin-top: 0.35rem; }
.divider { border: none; border-top: 1px solid var(--steel-line); margin: 1.2rem 0 0.4rem; }

/* ── Cards ── */
.response-card, .m-card, .finding {
    background: var(--navy-2); border: 1px solid var(--card-line); border-radius: 10px;
}
.response-card { padding: 1.15rem 1.4rem; margin-bottom: 0.85rem; animation: fadeIn 0.3s ease; }
.response-header { display: flex; align-items: baseline; gap: 0.8rem; flex-wrap: wrap; }
.response-title { font-family: var(--serif); font-size: 1.2rem; color: var(--white); }
.response-time { font-size: 0.72rem; color: var(--muted); margin-left: auto; }
.response-body { color: var(--mist); font-size: 0.9rem; line-height: 1.65; margin-top: 0.3rem; }
.response-body:first-child { margin-top: 0; }

.metrics-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 0.7rem; margin: 0.4rem 0 1rem; }
.m-card { padding: 0.85rem; text-align: center; }
.m-card .m-label { font-size: 0.68rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em; color: var(--mist); }
.m-card .m-val { font-size: 1.7rem; font-weight: 700; color: var(--white); }
.m-card.high .m-val { color: var(--high); }
.m-card.low .m-val { color: var(--low); }
.m-card.review .m-val { color: var(--review); }

.finding { padding: 0.9rem 1.15rem; margin-bottom: 0.6rem; transition: border-color 0.15s; }
.finding:hover { border-color: var(--steel); }
.finding-top { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
.finding .algo { font-weight: 700; font-size: 0.95rem; color: var(--white); }
.finding .conf { font-size: 0.72rem; color: var(--muted); }
.finding .file-ref { margin-left: auto; font-size: 0.74rem; color: var(--mist); font-family: var(--mono); overflow-wrap: anywhere; }
.finding .detail { font-size: 0.8rem; color: var(--mist); margin-top: 0.35rem; line-height: 1.5; }
.finding .reason { font-size: 0.8rem; color: var(--muted); margin-top: 0.25rem; }

.badge { display: inline-block; padding: 0.12rem 0.55rem; border-radius: 4px; font-size: 0.68rem; font-weight: 700; letter-spacing: 0.06em; }
.badge.high { background: var(--high-bg); color: var(--high); }
.badge.low { background: var(--low-bg); color: var(--low); }
.badge.review { background: var(--review-bg); color: var(--review); }

.rec-box { margin-top: 0.6rem; padding: 0.65rem 0.85rem; background: rgba(82,106,136,0.2); border-radius: 6px; border-left: 2px solid var(--steel); }
.rec-box .rec-label { font-size: 0.64rem; color: var(--mist); font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; }
.rec-box .rec-text { font-size: 0.82rem; color: var(--white); }
.rec-box .rec-note { color: var(--mist); margin-top: 2px; }

.summary { width: 100%; font-size: 0.88rem; border-collapse: collapse; }
.summary td { padding: 0.35rem 0; border: 0 !important; border-bottom: 1px solid var(--card-line) !important; }
.summary td:first-child { color: var(--mist); }

/* ── Buttons, inputs, export cards ── */
.stButton > button, .stDownloadButton > button {
    border-radius: 6px !important; font-weight: 700 !important; transition: transform 0.15s, background 0.15s !important;
}
.st-key-results .stButton > button, .st-key-inner .stButton > button, .st-key-upload_panel .stButton > button {
    background: var(--white) !important; color: var(--ink) !important; border: 1px solid var(--white) !important;
}
.stDownloadButton > button { background: var(--steel) !important; color: var(--white) !important; border: 1px solid var(--steel) !important; }
.stButton > button:hover, .stDownloadButton > button:hover { transform: translateY(-1px); }
[class*="st-key-export_"] .response-body { margin-bottom: 0.6rem; }
[class*="st-key-export_"] { background: var(--navy-2); border: 1px solid var(--card-line); border-radius: 10px; padding: 1.25rem; }
[data-testid="stWidgetLabel"] p { color: var(--mist) !important; }
[data-testid="stFileUploaderDropzone"] { background: var(--navy) !important; border: 1px dashed var(--steel) !important; }
[data-testid="stDataFrame"] { border: 1px solid var(--steel-line); border-radius: 10px; overflow: hidden; }

.footer { text-align: center; color: var(--muted); font-size: 0.72rem; letter-spacing: 0.06em; padding: 2.5rem 1rem 1.5rem; }

@keyframes fadeIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
"""

INNER_CSS = """
[data-testid="stMainBlockContainer"] { max-width: 1184px !important; padding: 6.5rem 2rem 0 !important; }
@media (max-width: 1100px) {
    [data-testid="stMainBlockContainer"] { padding: 0 1rem !important; }
    [data-testid="stLayoutWrapper"]:has(> .st-key-topnav) { position: static; }
    .st-key-topnav { background: none; padding-left: 0; padding-right: 0; }
    .st-key-topnav > div:first-child { position: static; flex-basis: 100% !important; }
    .brand { text-align: center; }
}
"""

HERO_CSS = """
[data-testid="stApp"] { background: #141F2E; }
[data-testid="stMainBlockContainer"] { max-width: 100% !important; padding: 0 !important; }
[data-testid="stMainBlockContainer"] > [data-testid="stVerticalBlock"] { gap: 0 !important; }

/* --hh is the hero height; --ih is the rendered height of the cover-fitted image. */
.st-key-hero {
    --hh: max(100vh, 640px, 49vw);  /* 49vw keeps the cylinder in frame on wide screens */
    --ih: max(var(--hh), 56.25vw);
    position: relative; width: 100% !important; flex: none !important;
    height: var(--hh) !important; min-height: var(--hh); overflow: hidden;
    background: #141F2E url("__HERO__") center top / cover no-repeat;
}
.st-key-hero [data-testid="stLayoutWrapper"], .st-key-hero [data-testid="stElementContainer"]:has(.st-key-hero_copy) { position: static; }

.st-key-hero_copy {
    position: absolute; left: 0; right: 0; width: auto !important; max-width: none !important; padding: 0 1rem;
    top: 38vh; transform: translateY(-38%);
    text-align: center;
}
.st-key-hero_copy div { width: 100% !important; max-width: none !important; }
.hero-sub { text-align: center; }
/* The middle grid column spans the chandelier's outer pipes, so both words touch them. */
.st-key-hero_copy .hero-title {
    display: grid; grid-template-columns: 1fr calc(var(--ih) * 16 / 9 * 0.145) 1fr;
}
.hero-title span:first-child { grid-column: 1; text-align: right; }
.hero-title span:last-child { grid-column: 3; text-align: left; }
.hero-title {
    font-family: var(--serif); font-size: clamp(4rem, 9.5vw, 8.5rem); line-height: 1.05; letter-spacing: 0.005em;
    color: #FFFFFF; text-shadow: 0 4px 28px rgba(10,18,30,0.55), 0 2px 8px rgba(10,18,30,0.45);
}
.hero-sub {
    font-size: clamp(0.95rem, 1.35vw, 1.15rem); color: #E6ECF3; margin-top: 1.1rem;
    text-shadow: 0 1px 4px rgba(9,13,18,0.95), 0 0 18px rgba(9,13,18,0.85);
}

/* Buttons flank the silver cylinder at the tip of the chandelier. */
.st-key-hero_actions {
    position: absolute; left: 50%; transform: translateX(-50%); width: min(660px, 100%) !important; padding: 0 1rem;
    top: min(calc(var(--ih) * 0.78), calc(var(--hh) - 110px));
}
.st-key-hero_actions [data-testid="stColumn"]:first-child [data-testid="stElementContainer"] { align-self: flex-end; }
.st-key-hero_actions button {
    min-width: 11rem; padding: 0.75rem 1.6rem !important; border-radius: 3px !important;
}
.st-key-hero_actions button p { font-weight: 700; letter-spacing: 0.04em; }
.st-key-btn_scan_path button { background: #FFFFFF !important; color: #090D12 !important; border: 1px solid #FFFFFF !important; }
.st-key-btn_upload button {
    background: rgba(20,31,46,0.55) !important; color: #FFFFFF !important; border: 1px solid rgba(255,255,255,0.45) !important;
}
.st-key-btn_upload button:hover { background: rgba(20,31,46,0.8) !important; border-color: #FFFFFF !important; }

.st-key-hero_status { position: absolute; bottom: 1rem; left: 50%; transform: translateX(-50%); width: min(560px, 92%) !important; text-align: center; }
.st-key-hero_status div { width: 100% !important; text-align: center; }
.jump { color: #FFFFFF !important; font-size: 0.78rem; letter-spacing: 0.08em; text-transform: uppercase; }

.st-key-upload_panel, .st-key-results { width: 100% !important; max-width: 1120px; margin: 0 auto; padding: 1.5rem 1.5rem 0; }
.st-key-upload_panel { max-width: 640px; animation: fadeIn 0.35s ease; }
.st-key-results { padding-top: 2.5rem; }
.st-key-upload_panel, .st-key-results { scroll-margin-top: 4rem; }
.st-key-scroller, [data-testid="stLayoutWrapper"]:has(> .st-key-scroller) { height: 0 !important; overflow: hidden; }

@media (max-width: 1100px) {
    [data-testid="stLayoutWrapper"]:has(> .st-key-topnav) { position: absolute; }
    .st-key-topnav > div:first-child { position: static; flex-basis: 100% !important; }
    .brand { text-align: center; }
}
@media (max-width: 768px) {
    .st-key-hero { --hh: max(100vh, 720px); }
    .st-key-hero_copy { top: 44vh; }
    .st-key-hero_copy .hero-title { display: flex; justify-content: center; }
    .hero-title span { width: auto !important; }
    .st-key-hero_actions { top: calc(var(--hh) - 150px); }
    .st-key-hero_actions [data-testid="stHorizontalBlock"] { flex-direction: column; align-items: center; gap: 0.7rem !important; }
    .st-key-hero_actions [data-testid="stColumn"] { width: auto !important; flex: none !important; min-width: 0 !important; }
    .st-key-hero_actions [data-testid="stColumn"]:nth-child(2) { display: none; }
    .st-key-hero_actions [data-testid="stColumn"]:first-child [data-testid="stElementContainer"] { align-self: center; }
    .st-key-hero_status { bottom: 0.25rem; }
    .metrics-row { grid-template-columns: repeat(2, 1fr); }
    .finding .file-ref { margin-left: 0; flex-basis: 100%; }
}
"""


@st.cache_resource
def hero_data_uri(mtime):
    """Hero image as a base64 data URI (JPEG-encoded in memory to keep reruns light)."""
    buf = io.BytesIO()
    with Image.open(os.path.join(BASE_DIR, "assets", "hero_quantum.png")) as img:
        img.convert("RGB").save(buf, "JPEG", quality=90, subsampling=0)
    return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()


def joane_font_face():
    """@font-face for JOANE when a font file is present in assets/fonts/."""
    formats = {".woff2": "woff2", ".woff": "woff", ".ttf": "truetype", ".otf": "opentype"}
    for path in sorted(glob.glob(os.path.join(BASE_DIR, "assets", "fonts", "*"))):
        name, ext = os.path.splitext(os.path.basename(path))
        if "joane" in name.lower() and ext.lower() in formats:
            with open(path, "rb") as f:
                data = base64.b64encode(f.read()).decode()
            return (f"@font-face {{ font-family: 'JOANE'; "
                    f"src: url(data:font/{ext[1:].lower()};base64,{data}) format('{formats[ext.lower()]}'); }}")
    return ""


def inject_css(page):
    if page == "New Scan":
        mtime = os.path.getmtime(os.path.join(BASE_DIR, "assets", "hero_quantum.png"))
        page_css = HERO_CSS.replace("__HERO__", hero_data_uri(mtime))
    else:
        page_css = INNER_CSS
    selected = f".st-key-nav_{PAGES.index(page)} button"
    active = (f"{selected} {{ color: #FFFFFF !important; }}"
              f"{selected} p {{ transform: scale(1.14); }}"
              f"{selected} p::after {{ content: ''; position: absolute; left: 0; right: 0; "
              "bottom: -5px; height: 1px; background: #FFFFFF; }")
    st.html(f"<style>{FONT_IMPORT}{joane_font_face()}{BASE_CSS}{page_css}{active}</style>")


# ── Session State ───────────────────────────────────────────────────

if "scan_result" not in st.session_state:
    st.session_state.scan_result = None
if "show_upload" not in st.session_state:
    st.session_state.show_upload = False
if "active_page" not in st.session_state:
    st.session_state.active_page = PAGES[0]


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
        marker=dict(colors=list(RISK_COLORS.values()), line=dict(color="#141F2E", width=2)),
        textinfo="label+percent", textposition="outside",
        textfont=dict(size=12, color="#CFD5DE"),
    )])
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#CFD5DE", family="Kulim Park, sans-serif"),
        margin=dict(l=10, r=10, t=30, b=30), height=300, showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True, theme=None, config={"displayModeBar": False})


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
            <div class="rec-text rec-note">{a.get('recommendation','')}</div>
            {impl_html}
        </div>"""

    finding_html = f"""
    <div class="finding">
        <div class="finding-top">
            <span class="algo">{a['algorithm']}</span>
            <span class="badge {rl}">{a.get('risk_level','')}</span>
            <span class="conf">{conf} conf.</span>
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
# NAVIGATION
# ══════════════════════════════════════════════════════════════════════

BRAND_HTML = '<div class="brand">CodeCrypt</div>'


def go_to(page):
    st.session_state.active_page = page


def render_nav():
    with st.container(key="topnav"):
        st.markdown(BRAND_HTML, unsafe_allow_html=True)
        for i, name in enumerate(PAGES):
            st.button(name, key=f"nav_{i}", type="tertiary", on_click=go_to, args=(name,))


def page_header(title, subtitle):
    st.markdown(f'<div class="page-title">{title}</div><div class="page-sub">{subtitle}</div>'
                '<hr class="divider">', unsafe_allow_html=True)


def render_footer():
    st.markdown('<div class="footer">CodeCrypt · BMSIT&M · SIH 2026 · SIH26164</div>', unsafe_allow_html=True)


def scroll_to(key):
    """Smoothly bring a keyed container into view."""
    with st.container(key="scroller"):
        components.html(
            f"""<script>
            // {datetime.now().isoformat()}
            setTimeout(() => {{
                const el = window.parent.document.querySelector('.st-key-{key}');
                if (el) el.scrollIntoView({{behavior: 'smooth', block: 'start'}});
            }}, 250);
            </script>""",
            height=0,
        )


# ══════════════════════════════════════════════════════════════════════
# PAGES
# ══════════════════════════════════════════════════════════════════════

def render_results(result):
    assets = result["assets"]
    st.markdown(f"""
    <div class="response-card">
        <div class="response-header">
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


def page_new_scan():
    with st.container(key="hero"):
        with st.container(key="hero_copy"):
            st.markdown(
                '<div class="hero-title" role="heading" aria-level="1" aria-label="CodeCrypt">'
                '<span>Code</span><span>Crypt</span></div>'
                '<div class="hero-sub">Source-Code Cryptography Scanner &amp; Post-Quantum Migration Advisor</div>',
                unsafe_allow_html=True,
            )
        with st.container(key="hero_actions"):
            left, _, right = st.columns([1.2, 0.9, 1.2])
            with left:
                sample_run = st.button("Run Sample", key="btn_scan_path")
            with right:
                upload_btn = st.button("Upload File", key="btn_upload")
        status = st.container(key="hero_status")

    if sample_run:
        st.session_state.show_upload = False
    if upload_btn:
        st.session_state.show_upload = True

    scan_target = os.path.join(BASE_DIR, "sample_project") if sample_run else None

    # ── ZIP upload ──
    if st.session_state.show_upload:
        with st.container(key="upload_panel"):
            st.markdown('<div class="response-title">Upload a ZIP file</div>', unsafe_allow_html=True)
            uploaded = st.file_uploader("Project ZIP", type=["zip"], label_visibility="collapsed")
            if uploaded and st.button("Scan Uploaded Project", key="do_scan_zip"):
                extracted = handle_zip(uploaded)
                if extracted:
                    scan_target = extracted
                else:
                    st.error("Could not extract ZIP.")

    # ── Run scan ──
    if scan_target:
        with status:
            st.session_state.scan_result = run_scan(scan_target)

    # ── Results ──
    if st.session_state.scan_result:
        with status:
            st.markdown('<a class="jump" href="#scan-results" target="_self">View scan results ↓</a>',
                        unsafe_allow_html=True)
        with st.container(key="results"):
            st.markdown('<div id="scan-results"></div>', unsafe_allow_html=True)
            render_results(st.session_state.scan_result)

    if scan_target:
        scroll_to("results")
    elif upload_btn:
        scroll_to("upload_panel")


def page_inventory():
    page_header("Cryptographic Inventory", "All discovered cryptographic assets")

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


def page_risk_analysis():
    page_header("Risk Analysis", "Quantum risk based on Shor\'s and Grover\'s algorithms")

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        assets = st.session_state.scan_result["assets"]
        h, l, r = render_metrics(st.session_state.scan_result)

        if assets:
            df = pd.DataFrame(assets)
            ra = df.groupby(["algorithm","risk_level"]).size().reset_index(name="count")
            fig = go.Figure()
            for rl, color in RISK_COLORS.items():
                d = ra[ra["risk_level"]==rl]
                if not d.empty:
                    fig.add_trace(go.Bar(x=d["algorithm"], y=d["count"], name=rl, marker_color=color))
            grid = "rgba(207,213,222,0.12)"
            fig.update_layout(
                barmode="stack", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#CFD5DE", size=11, family="Kulim Park, sans-serif"),
                xaxis=dict(gridcolor=grid, linecolor=grid, automargin=True, tickangle=-45), yaxis=dict(gridcolor=grid, zerolinecolor=grid),
                margin=dict(l=20,r=20,t=20,b=20), height=340, legend=dict(title=""),
            )
            st.plotly_chart(fig, use_container_width=True, theme=None, config={"displayModeBar": False})

        for rl in ["HIGH","REVIEW","LOW"]:
            la = [a for a in assets if a.get("risk_level")==rl]
            if not la:
                continue
            st.markdown(f"""
            <div class="response-card">
                <div class="response-header">
                    <div class="response-title">{rl} — {len(la)} findings</div>
                </div>
            </div>
            """, unsafe_allow_html=True)
            for a in la:
                render_finding(a)


def page_recommendations():
    page_header("PQC Recommendations", "Usage-aware post-quantum migration guidance")

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        act = [a for a in st.session_state.scan_result["assets"] if a.get("risk_level") in ("HIGH","REVIEW")]
        if not act:
            st.markdown('<div class="response-card"><div class="response-body">No findings require action.</div></div>', unsafe_allow_html=True)
        else:
            st.markdown(f"""
            <div class="response-card">
                <div class="response-header">
                    <div class="response-title">{len(act)} findings need attention</div>
                </div>
                <div class="response-body">Recommendations depend on detected usage. Unknown usage → manual review.</div>
            </div>
            """, unsafe_allow_html=True)
            for a in act:
                render_finding(a, show_rec=True)


def page_cbom():
    page_header("CBOM Report", "Cryptographic Bill of Materials")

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
                <div class="response-title">{result['project_name']}</div>
                <div class="response-time">{result['scan_timestamp'][:19]}</div>
            </div>
            <div class="response-body">
                <table class="summary">
                    <tr><td>Files</td><td>{result['files_scanned']}</td></tr>
                    <tr><td>Assets</td><td>{len(assets)}</td></tr>
                    <tr><td><span class="badge high">HIGH</span></td><td>{h}</td></tr>
                    <tr><td><span class="badge low">LOW</span></td><td>{l}</td></tr>
                    <tr><td><span class="badge review">REVIEW</span></td><td>{r}</td></tr>
                </table>
            </div>
        </div>
        """, unsafe_allow_html=True)
        for cat in sorted(set(a.get("category","") for a in assets)):
            ca = [a for a in assets if a.get("category")==cat]
            st.markdown(f'<div class="response-card"><div class="response-header"><div class="response-title">{cat} ({len(ca)})</div></div></div>', unsafe_allow_html=True)
            for a in ca:
                render_finding(a, show_rec=True)


def page_export():
    page_header("Export Reports", "Download in JSON, CSV, or HTML")

    if not st.session_state.scan_result:
        st.markdown('<div class="response-card"><div class="response-body">Run a scan first.</div></div>', unsafe_allow_html=True)
    else:
        result = st.session_state.scan_result
        odir = os.path.join(os.path.dirname(__file__), "reports_output")
        formats = [
            ("json", "JSON", "Structured CBOM for tooling and pipelines.", generate_json_report, "application/json"),
            ("csv", "CSV", "One row per finding, ready for spreadsheets.", generate_csv_report, "text/csv"),
            ("html", "HTML", "Self-contained report to read or share.", generate_html_report, "text/html"),
        ]
        for col, (key, label, desc, generate, mime) in zip(st.columns(3), formats):
            with col, st.container(key=f"export_{key}"):
                st.markdown(f'<div class="response-title">{label}</div><div class="response-body">{desc}</div>',
                            unsafe_allow_html=True)
                if st.button(f"Generate {label}", key=f"gen_{key}", use_container_width=True):
                    p = generate(result, odir)
                    with open(p) as f:
                        st.download_button(f"Download {label}", f.read(), file_name=os.path.basename(p),
                                           mime=mime, use_container_width=True)


def page_history():
    page_header("Scan History", "Previous scans")

    history = get_history()
    if not history:
        st.markdown('<div class="response-card"><div class="response-body">No scans yet.</div></div>', unsafe_allow_html=True)
    else:
        for h in history:
            st.markdown(f"""
            <div class="finding">
                <div class="finding-top">
                    <span class="algo">{h.get('project_name','')}</span>
                    <span class="conf">{h.get('scan_date','')[:19]}</span>
                </div>
                <div class="detail">
                    {h.get('files_scanned',0)} files · {h.get('total_assets',0)} assets ·
                    <span style="color:var(--high);">{h.get('high_risk',0)} HIGH</span> ·
                    <span style="color:var(--low);">{h.get('low_risk',0)} LOW</span> ·
                    <span style="color:var(--review);">{h.get('review_risk',0)} REVIEW</span>
                </div>
            </div>
            """, unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════
# ROUTER
# ══════════════════════════════════════════════════════════════════════

page = st.session_state.active_page
inject_css(page)
render_nav()

if page == "New Scan":
    page_new_scan()
    render_footer()
else:
    renderer = {
        "Inventory": page_inventory,
        "Risk Analysis": page_risk_analysis,
        "PQC Recommendations": page_recommendations,
        "CBOM Report": page_cbom,
        "Export Reports": page_export,
        "Scan History": page_history,
    }[page]
    with st.container(key="inner"):
        renderer()
        render_footer()
