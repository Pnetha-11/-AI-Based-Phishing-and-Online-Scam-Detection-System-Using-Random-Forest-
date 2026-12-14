"""Shared record transformations and exports; never synthesizes scan data."""
from __future__ import annotations
import csv
import io
import json
import re
from datetime import datetime, timezone
import pandas as pd
from database import db_operations

COLUMNS = ["scan_id", "created_at", "input_type", "submitted_input", "classification", "risk_score"]

def history_frame(rows):
    return pd.DataFrame([dict(r) for r in rows], columns=COLUMNS)

def count_url_scans(rows):
    """The URL counter excludes message and screenshot analyses."""
    return sum(1 for row in rows if row["input_type"] == "url")

def scan_label(scan_id):
    return f"SCN-{int(scan_id):06d}"

def normalized_search(text):
    text = (text or "").strip()
    match = re.fullmatch(r"(?:SCN-|#)(\d+)", text, re.I)
    return str(int(match.group(1))) if match else text

def csv_export(rows):
    """Escape spreadsheet formula prefixes without changing stored records."""
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=COLUMNS)
    writer.writeheader()
    for row in rows:
        values = {key: dict(row).get(key, "") for key in COLUMNS}
        for key, value in values.items():
            if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                values[key] = "'" + value
        writer.writerow(values)
    return stream.getvalue().encode("utf-8-sig")

def detail_result(detail):
    raw = detail["result"]
    rich = {}
    if raw.get("analysis_json"):
        try:
            rich = json.loads(raw["analysis_json"])
        except (ValueError, TypeError):
            pass
    return {
        **rich,
        "risk_score": raw["risk_score"], "classification": raw["classification"],
        "explanation": raw.get("explanation") or "No explanation was recorded.",
        "ml_prediction": raw.get("ml_prediction"),
        "red_flags": [{**f, "name": f["flag_name"]} for f in detail["red_flags"]],
        "trust_signals": [{**s, "name": s["signal_name"]} for s in detail["trust_signals"]],
        "recommendations": [r["recommendation_text"] for r in detail["recommendations"]],
        "input_type": detail["history"]["input_type"], "scan_id": detail["history"]["scan_id"],
        "created_at": detail["history"]["created_at"],
    }

def save_analysis(input_type, submitted, result):
    result["input_type"] = input_type
    scan_id = db_operations.save_scan(
        input_type=input_type, submitted_input=submitted,
        risk_score=result["risk_score"], classification=result["classification"],
        ml_prediction=result.get("ml_prediction"), explanation=result["explanation"],
        red_flags=result["red_flags"], trust_signals=result["trust_signals"],
        recommendations=result["recommendations"], analysis_details=result,
    )
    result["scan_id"] = scan_id
    record = db_operations.get_scan_detail(scan_id)
    result["created_at"] = record["history"]["created_at"] if record else datetime.now(timezone.utc).isoformat()
    return scan_id

def risk_bands(frame):
    bands = [("Safe", 0, 29), ("Suspicious", 30, 69), ("Malicious", 70, 100)]
    return [(label, int(frame["risk_score"].between(lo, hi).sum())) for label, lo, hi in bands]

def daily_counts(frame):
    if frame.empty:
        return pd.DataFrame(columns=["date", "scans"])
    dates = pd.to_datetime(frame["created_at"], errors="coerce", utc=True)
    return dates.dt.strftime("%Y-%m-%d").dropna().value_counts().sort_index().rename_axis("date").reset_index(name="scans")
