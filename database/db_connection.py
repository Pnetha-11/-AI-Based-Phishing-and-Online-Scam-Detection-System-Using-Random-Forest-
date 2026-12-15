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


# ---------------------------------------------------------------------------
# DB-API compatibility shim
# ---------------------------------------------------------------------------
# The operations layer was written against sqlite3.Connection.execute().
# psycopg2 connections only expose cursors, so wrap the connection to give
# both engines the same .execute(sql, params).fetchone()/fetchall() surface.
class _PgCursorShim:
    """Wraps a psycopg2 cursor with sqlite3-like convenience (execute returns self)."""

    def __init__(self, cursor):
        self._cur = cursor

    def execute(self, sql, params=None):
        # sqlite3 uses ? placeholders; psycopg2 uses %s.
        if params is not None:
            sql = sql.replace("?", "%s")
            self._cur.execute(sql, tuple(params))
        else:
            self._cur.execute(sql)
        return self

    @property
    def lastrowid(self):
        # Postgres path uses RETURNING; sqlite path uses lastrowid on cursor.
        return None

    @property
    def rowcount(self):
        return self._cur.rowcount

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    def __iter__(self):
        return iter(self._cur)


class _PgConnectionShim:
    """Wraps a psycopg2 connection so conn.execute(...) works like sqlite3."""

    def __init__(self, conn):
        self._conn = conn
        self._cursor = _PgCursorShim(conn.cursor())

    def execute(self, sql, params=None):
        return self._cursor.execute(sql, params)

    def executescript(self, script: str):
        # psycopg2 execute() accepts a multi-statement string in one call.
        self._cursor._cur.execute(script)
        return self

    def cursor(self):
        return self._cursor

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        try:
            self._cursor._cur.close()
        finally:
            self._conn.close()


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
        raw = psycopg2.connect(url, cursor_factory=RealDictCursor)
        conn = _PgConnectionShim(raw)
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
            # psycopg2 has no executescript(); execute() accepts one
            # multi-statement string and runs them all.
            conn.execute(_postgres_schema())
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