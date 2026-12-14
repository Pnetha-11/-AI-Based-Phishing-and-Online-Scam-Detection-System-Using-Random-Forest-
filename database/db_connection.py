"""SQLite connection management.

Provides a single source of truth for the database path and a context-managed
connection that enables foreign-key enforcement and uses parameterized queries
throughout (never string-interpolated SQL).
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

import config


def get_connection() -> sqlite3.Connection:
    """Return a new connection with row factory and FK enforcement enabled."""
    conn = sqlite3.connect(str(config.DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def managed_connection() -> Iterator[sqlite3.Connection]:
    """Context manager that commits on success and rolls back on error."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()