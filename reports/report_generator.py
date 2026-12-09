"""
report_generator.py — Generates CBOM-style reports in JSON, CSV, and HTML.

CBOM = Cryptographic Bill of Materials — a structured inventory of all
cryptographic assets found in a project, with risk and recommendation data.
"""

import csv
import json
import os
from datetime import datetime


def generate_json_report(scan_result, output_dir="reports_output"):
    """Generate a CBOM-style JSON report."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codecrypt_report_{timestamp}.json"
    filepath = os.path.join(output_dir, filename)

    report = _build_report_data(scan_result)

    with open(filepath, "w") as f:
        json.dump(report, f, indent=2, default=str)

    return filepath


def generate_csv_report(scan_result, output_dir="reports_output"):
    """Generate a CSV report of all findings."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codecrypt_report_{timestamp}.csv"
    filepath = os.path.join(output_dir, filename)

    headers = [
        "File", "Line", "Algorithm", "Key Size", "Category",
        "Usage", "Usage Known", "Confidence", "Detection Method",
        "Risk Level", "Risk Reason", "Recommendation", "PQC Standard", "Implementation", "Replacement Code",
    ]

    with open(filepath, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for asset in scan_result.get("assets", []):
            writer.writerow([
                asset.get("file", ""),
                asset.get("line", ""),
                asset.get("algorithm", ""),
                asset.get("key_size", ""),
                asset.get("category", ""),
                asset.get("usage", ""),
                asset.get("usage_known", ""),
                asset.get("confidence", ""),
                asset.get("detection_method", ""),
                asset.get("risk_level", ""),
                asset.get("risk_reason", ""),
                asset.get("recommendation", ""),
                asset.get("pqc_standard", ""),
                asset.get("implementation", ""),
                asset.get("replacement_code", ""),
            ])

    return filepath


def _code_block(a):
    import html
    code = a.get("replacement_code")
    return f"<pre>{html.escape(code)}</pre>" if code else ""


def generate_html_report(scan_result, output_dir="reports_output"):
    """Generate a styled HTML CBOM report."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"codecrypt_report_{timestamp}.html"
    filepath = os.path.join(output_dir, filename)

    report = _build_report_data(scan_result)
    html = _render_html(report)

    with open(filepath, "w") as f:
        f.write(html)

    return filepath


def _build_report_data(scan_result):
    """Build the structured report dictionary."""
    assets = scan_result.get("assets", [])
    high = sum(1 for a in assets if a.get("risk_level") == "HIGH")
    low = sum(1 for a in assets if a.get("risk_level") == "LOW")
    review = sum(1 for a in assets if a.get("risk_level") == "REVIEW")

    return {
        "report_title": "CodeCrypt — Cryptographic Bill of Materials",
        "project": scan_result.get("project_name", "Unknown"),
        "scan_timestamp": scan_result.get("scan_timestamp", datetime.now().isoformat()),
        "files_scanned": scan_result.get("files_scanned", 0),
        "total_assets": len(assets),
        "risk_summary": {"HIGH": high, "LOW": low, "REVIEW": review},
        "assets": assets,
    }


def _render_html(report):
    """Render the report dict into an HTML string."""
    assets_html = ""
    for a in report["assets"]:
        risk_class = a.get("risk_level", "REVIEW").lower()
        assets_html += f"""
        <tr class="{risk_class}">
          <td>{a.get('file','')}</td>
          <td>{a.get('line','')}</td>
          <td>{a.get('algorithm','')}</td>
          <td>{a.get('key_size','—')}</td>
          <td>{a.get('category','')}</td>
          <td>{a.get('confidence','')}</td>
          <td><span class="badge {risk_class}">{a.get('risk_level','')}</span></td>
          <td>{a.get('risk_reason','')}</td>
          <td>{a.get('recommendation','')}<br><em>{a.get('implementation','')}</em>{_code_block(a)}</td>
        </tr>"""

    rs = report["risk_summary"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CodeCrypt Report</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 2rem; background: #f5f7fa; color: #1a1a2e; }}
  h1 {{ color: #16213e; border-bottom: 3px solid #0f3460; padding-bottom: 0.5rem; }}
  h2 {{ color: #0f3460; margin-top: 2rem; }}
  .summary {{ display: flex; gap: 1rem; margin: 1rem 0; }}
  .card {{ background: white; border-radius: 8px; padding: 1rem 1.5rem; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; min-width: 120px; }}
  .card .number {{ font-size: 2rem; font-weight: bold; }}
  .card.high .number {{ color: #e74c3c; }}
  .card.low .number {{ color: #27ae60; }}
  .card.review .number {{ color: #f39c12; }}
  table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-top: 1rem; }}
  th {{ background: #16213e; color: white; padding: 0.75rem; text-align: left; font-size: 0.85rem; }}
  td {{ padding: 0.6rem 0.75rem; border-bottom: 1px solid #eee; font-size: 0.85rem; }}
  tr:hover {{ background: #f0f4ff; }}
  .badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; font-weight: bold; font-size: 0.8rem; }}
  .badge.high {{ background: #fde8e8; color: #e74c3c; }}
  .badge.low {{ background: #e8fde8; color: #27ae60; }}
  .badge.review {{ background: #fef3e2; color: #f39c12; }}
  .footer {{ margin-top: 2rem; color: #888; font-size: 0.85rem; }}
</style>
</head>
<body>
<h1>🔐 CodeCrypt Report</h1>
<p><strong>Project:</strong> {report['project']}<br>
<strong>Scan Date:</strong> {report['scan_timestamp']}<br>
<strong>Files Scanned:</strong> {report['files_scanned']}</p>

<h2>Risk Summary</h2>
<div class="summary">
  <div class="card"><div>Total Assets</div><div class="number">{report['total_assets']}</div></div>
  <div class="card high"><div>HIGH</div><div class="number">{rs['HIGH']}</div></div>
  <div class="card low"><div>LOW</div><div class="number">{rs['LOW']}</div></div>
  <div class="card review"><div>REVIEW</div><div class="number">{rs['REVIEW']}</div></div>
</div>

<h2>Cryptographic Inventory</h2>
<table>
<tr><th>File</th><th>Line</th><th>Algorithm</th><th>Key Size</th><th>Category</th><th>Confidence</th><th>Risk</th><th>Reason</th><th>Recommendation</th></tr>
{assets_html}
</table>

<div class="footer">
  Generated by CodeCrypt — BMSIT&M Mini Project (SIH26164)
</div>
</body>
</html>"""
