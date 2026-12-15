"""Database connection management — supports SQLite (local) and PostgreSQL (Vercel Postgres).

On Vercel, set POSTGRES_URL environment variable to the Vercel Postgres connection string.
The schema is compatible between both engines with minor type adjustments.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator, Optional

import config


def _is_postgres() -> bool:
    return bool(os.environ.get("POSTGRES_URL"))


def _postgres_url() -> Optional[str]:
    return os.environ.get("POSTGRES_URL")


@contextmanager
def managed_connection() -> Iterator[sqlite3.Connection]:
    """Context manager returning a connection (SQLite or psycopg2).

    For SQLite: returns sqlite3.Connection with row_factory=sqlite3.Row, FK enforcement.
    For Postgres: returns psycopg2 connection with RealDictCursor.
    """
    if _is_postgres():
        import psycopg2
        from psycopg2.extras import RealDictCursor

        url = _postgres_url()
        conn = psycopg2.connect(url, cursor_factory=RealDictCursor)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        # Local SQLite path
        config.DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(config.DB_PATH))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_schema() -> None:
    """Create tables in the active database (SQLite or Postgres)."""
    with managed_connection() as conn:
        if _is_postgres():
            schema = _postgres_schema()
        else:
            schema = config.SCHEMA_PATH.read_text(encoding="utf-8")
        conn.executescript(schema)
        # Ensure analysis_json column exists (Postgres uses ALTER TABLE differently)
        if _is_postgres():
            try:
                conn.execute("""
                    ALTER TABLE detection_results
                    ADD COLUMN IF NOT EXISTS analysis_json TEXT
                """)
            except Exception:
                pass
        else:
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(detection_results)")}
            if "analysis_json" not in columns:
                conn.execute("ALTER TABLE detection_results ADD COLUMN analysis_json TEXT")


def _postgres_schema() -> str:
    """PostgreSQL-compatible schema (adapted from schema.sql)."""
    return """
    CREATE TABLE IF NOT EXISTS scan_history (
        scan_id SERIAL PRIMARY KEY,
        input_type TEXT NOT NULL,
        submitted_input TEXT NOT NULL,
        created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS detection_results (
        scan_id INTEGER PRIMARY KEY REFERENCES scan_history(scan_id) ON DELETE CASCADE,
        risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
        classification TEXT NOT NULL,
        ml_prediction TEXT,
        explanation TEXT,
        analysis_json TEXT
    );

    CREATE TABLE IF NOT EXISTS red_flags (
        flag_id SERIAL PRIMARY KEY,
        scan_id INTEGER NOT NULL REFERENCES scan_history(scan_id) ON DELETE CASCADE,
        flag_name TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trust_signals (
        signal_id SERIAL PRIMARY KEY,
        scan_id INTEGER NOT NULL REFERENCES scan_history(scan_id) ON DELETE CASCADE,
        signal_name TEXT NOT NULL,
        description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS recommendations (
        rec_id SERIAL PRIMARY KEY,
        scan_id INTEGER NOT NULL REFERENCES scan_history(scan_id) ON DELETE CASCADE,
        recommendation_text TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_scan_history_created_at ON scan_history(created_at);
    CREATE INDEX IF NOT EXISTS idx_scan_history_input_type ON scan_history(input_type);
    CREATE INDEX IF NOT EXISTS idx_detection_results_classification ON detection_results(classification);
    """


# Backward compatibility for existing imports
def get_connection():
    """Legacy function — prefer managed_connection() context manager."""
    import warnings
    warnings.warn("get_connection() is deprecated; use managed_connection()", DeprecationWarning)
    if _is_postgres():
        import psycopg2
        from psycopg2.extras import RealDictCursor
        return psycopg2.connect(_postgres_url(), cursor_factory=RealDictCursor)
    config.DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(config.DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn