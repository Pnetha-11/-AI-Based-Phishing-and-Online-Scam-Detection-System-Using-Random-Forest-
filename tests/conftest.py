"""Tests never write to the user's history."""
from __future__ import annotations
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import config
from database import db_operations

@pytest.fixture
def isolated_db(tmp_path,monkeypatch):
    monkeypatch.setattr(config,"DB_PATH",tmp_path/"test.db")
    db_operations.init_db()
    return db_operations
