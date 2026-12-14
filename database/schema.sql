-- Phishing & Scam Detection System - SQLite schema
-- Foreign keys are enforced via PRAGMA foreign_keys = ON in db_connection.py

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scan_history (
    scan_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    input_type      TEXT    NOT NULL,           -- 'url' | 'message' | 'image'
    submitted_input TEXT    NOT NULL,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS detection_results (
    result_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL,
    risk_score      INTEGER NOT NULL,           -- 0-100
    classification  TEXT    NOT NULL,           -- Safe | Suspicious | Malicious
    ml_prediction   TEXT,                       -- model output if available
    explanation     TEXT,
    analysis_json   TEXT,                       -- optional rich evidence for new scans
    FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS red_flags (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL,
    flag_name       TEXT    NOT NULL,
    description     TEXT,
    severity        TEXT,                       -- low | medium | high
    FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS trust_signals (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL,
    signal_name     TEXT    NOT NULL,
    description     TEXT,
    FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recommendations (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER NOT NULL,
    recommendation_text TEXT    NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_history_type  ON scan_history (input_type);
CREATE INDEX IF NOT EXISTS idx_scan_history_date  ON scan_history (created_at);
CREATE INDEX IF NOT EXISTS idx_results_scan       ON detection_results (scan_id);