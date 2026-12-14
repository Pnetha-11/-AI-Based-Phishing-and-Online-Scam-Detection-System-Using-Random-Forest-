"""Database operations for the Phishing & Scam Detection System.

All SQL is parameterized. The module initializes the schema on first use and
exposes high-level helpers used by the frontend and (later) the backend.
"""
from __future__ import annotations

import sqlite3
import json
from typing import Any, Optional

import config
from database.db_connection import managed_connection


# ---------------------------------------------------------------------------
# Initialization
# ---------------------------------------------------------------------------
def init_db() -> None:
    """Create the database and tables from schema.sql if they do not exist."""
    config.DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    schema = config.SCHEMA_PATH.read_text(encoding="utf-8")
    with managed_connection() as conn:
        conn.executescript(schema)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(detection_results)")}
        if "analysis_json" not in columns:
            conn.execute("ALTER TABLE detection_results ADD COLUMN analysis_json TEXT")


# ---------------------------------------------------------------------------
# Insert a full scan (history + result + flags + signals + recommendations)
# ---------------------------------------------------------------------------
def save_scan(
    input_type: str,
    submitted_input: str,
    risk_score: int,
    classification: str,
    ml_prediction: Optional[str],
    explanation: str,
    red_flags: list[dict[str, Any]],
    trust_signals: list[dict[str, Any]],
    recommendations: list[str],
    analysis_details: Optional[dict[str, Any]] = None,
) -> int:
    """Persist a complete scan atomically and return the new scan_id."""
    with managed_connection() as conn:
        cur = conn.execute(
            "INSERT INTO scan_history (input_type, submitted_input) VALUES (?, ?)",
            (input_type, submitted_input),
        )
        scan_id = int(cur.lastrowid)

        conn.execute(
            "INSERT INTO detection_results "
            "(scan_id, risk_score, classification, ml_prediction, explanation, analysis_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (scan_id, risk_score, classification, ml_prediction, explanation,
             json.dumps(analysis_details, ensure_ascii=False) if analysis_details else None),
        )

        for flag in red_flags:
            conn.execute(
                "INSERT INTO red_flags (scan_id, flag_name, description, severity) "
                "VALUES (?, ?, ?, ?)",
                (scan_id, flag.get("name", "Flag"),
                 flag.get("description", ""), flag.get("severity", "medium")),
            )

        for sig in trust_signals:
            conn.execute(
                "INSERT INTO trust_signals (scan_id, signal_name, description) "
                "VALUES (?, ?, ?)",
                (scan_id, sig.get("name", "Signal"), sig.get("description", "")),
            )

        for rec in recommendations:
            conn.execute(
                "INSERT INTO recommendations (scan_id, recommendation_text) VALUES (?, ?)",
                (scan_id, rec),
            )

        return scan_id


# ---------------------------------------------------------------------------
# Retrieval
# ---------------------------------------------------------------------------
def get_history(
    input_type: Optional[str] = None,
    search: Optional[str] = None,
    classification: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    newest_first: bool = True,
    limit: int = 500,
) -> list[sqlite3.Row]:
    """Return scan history rows joined with their result.

    All filters are optional and applied via parameterized SQL.
    """
    query = [
        "SELECT h.scan_id, h.input_type, h.submitted_input, h.created_at,",
        "       r.risk_score, r.classification",
        "FROM scan_history h",
        "LEFT JOIN detection_results r ON r.scan_id = h.scan_id",
        "WHERE 1=1",
    ]
    params: list[Any] = []
    if input_type and input_type != "All":
        query.append("AND h.input_type = ?")
        params.append(input_type)
    if classification and classification != "All":
        query.append("AND r.classification = ?")
        params.append(classification)
    if search:
        query.append("AND (h.submitted_input LIKE ? OR CAST(h.scan_id AS TEXT) LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%"])
    if date_from:
        query.append("AND date(h.created_at) >= date(?)")
        params.append(date_from)
    if date_to:
        query.append("AND date(h.created_at) <= date(?)")
        params.append(date_to)
    order = "DESC" if newest_first else "ASC"
    query.append(f"ORDER BY h.created_at {order}, h.scan_id {order} LIMIT ?")
    params.append(limit)

    with managed_connection() as conn:
        return conn.execute(" ".join(query), params).fetchall()


def get_scan_detail(scan_id: int) -> Optional[dict[str, Any]]:
    """Return the full record for one scan, or None if it does not exist."""
    with managed_connection() as conn:
        history = conn.execute(
            "SELECT * FROM scan_history WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if history is None:
            return None
        result = conn.execute(
            "SELECT * FROM detection_results WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        flags = conn.execute(
            "SELECT * FROM red_flags WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        signals = conn.execute(
            "SELECT * FROM trust_signals WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        recs = conn.execute(
            "SELECT * FROM recommendations WHERE scan_id = ?", (scan_id,)
        ).fetchall()
    return {
        "history": dict(history),
        "result": dict(result) if result else None,
        "red_flags": [dict(f) for f in flags],
        "trust_signals": [dict(s) for s in signals],
        "recommendations": [dict(r) for r in recs],
    }


def get_stats() -> dict[str, int]:
    """Return aggregate counts for the dashboard (computed live, never faked)."""
    with managed_connection() as conn:
        total = conn.execute("SELECT COUNT(*) AS c FROM scan_history").fetchone()["c"]
        rows = conn.execute(
            "SELECT classification, COUNT(*) AS c FROM detection_results GROUP BY classification"
        ).fetchall()
    counts = {config.CLASS_SAFE: 0, config.CLASS_SUSPICIOUS: 0, config.CLASS_MALICIOUS: 0}
    for row in rows:
        counts[row["classification"]] = row["c"]
    return {
        "total": total,
        "safe": counts[config.CLASS_SAFE],
        "suspicious": counts[config.CLASS_SUSPICIOUS],
        "malicious": counts[config.CLASS_MALICIOUS],
    }


# ---------------------------------------------------------------------------
# Deletion
# ---------------------------------------------------------------------------
def delete_scan(scan_id: int) -> bool:
    """Delete one scan and its children (cascade). Returns True if a row went."""
    with managed_connection() as conn:
        cur = conn.execute("DELETE FROM scan_history WHERE scan_id = ?", (scan_id,))
        return cur.rowcount > 0


def clear_history() -> int:
    """Delete all scans. Returns the number of scan_history rows removed."""
    with managed_connection() as conn:
        cur = conn.execute("DELETE FROM scan_history")
        return cur.rowcount