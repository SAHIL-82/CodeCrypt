"""
db.py — SQLite-based scan history.

Stores a summary of each scan so the user can review past results.
Uses a single table with no authentication (appropriate for a local tool).
"""

import json
import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "quantumsafescan.db")


def _get_connection():
    """Get a connection to the SQLite database, creating it if needed."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_name TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            files_scanned INTEGER DEFAULT 0,
            total_assets INTEGER DEFAULT 0,
            high_risk INTEGER DEFAULT 0,
            low_risk INTEGER DEFAULT 0,
            review_risk INTEGER DEFAULT 0,
            scan_data TEXT
        )
    """)
    conn.commit()
    return conn


def save_scan(scan_result):
    """Save a scan result to the history database."""
    conn = _get_connection()
    assets = scan_result.get("assets", [])
    high = sum(1 for a in assets if a.get("risk_level") == "HIGH")
    low = sum(1 for a in assets if a.get("risk_level") == "LOW")
    review = sum(1 for a in assets if a.get("risk_level") == "REVIEW")

    conn.execute(
        """INSERT INTO scan_history
           (project_name, scan_date, files_scanned, total_assets,
            high_risk, low_risk, review_risk, scan_data)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            scan_result.get("project_name", "Unknown"),
            scan_result.get("scan_timestamp", datetime.now().isoformat()),
            scan_result.get("files_scanned", 0),
            len(assets),
            high,
            low,
            review,
            json.dumps(scan_result, default=str),
        ),
    )
    conn.commit()
    conn.close()


def get_history():
    """Retrieve all past scan summaries (newest first)."""
    conn = _get_connection()
    rows = conn.execute(
        "SELECT * FROM scan_history ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan_by_id(scan_id):
    """Retrieve full scan data by ID."""
    conn = _get_connection()
    row = conn.execute(
        "SELECT scan_data FROM scan_history WHERE id = ?", (scan_id,)
    ).fetchone()
    conn.close()
    if row and row["scan_data"]:
        return json.loads(row["scan_data"])
    return None
