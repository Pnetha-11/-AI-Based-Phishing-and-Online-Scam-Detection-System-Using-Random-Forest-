"""Portable audit of real inference and SQLite roundtrips in an isolated DB."""
from __future__ import annotations
import sys
import tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import config
from backend import input_processing
from database import db_operations
from frontend.data import save_analysis

def run_audit():
    original=config.DB_PATH
    cases=[("message","Hi, your package will arrive tomorrow afternoon."),("message","URGENT: Your SBI account is blocked. Verify your OTP 483920 at http://sbi-verify.tk immediately."),("message","Congratulations! You won $10,000 lottery. Click http://bit.ly/claim to claim prize."),("url","http://paypal-secure-verify.tk/login/account")]
    try:
        with tempfile.TemporaryDirectory() as directory:
            config.DB_PATH=Path(directory)/"audit.db";db_operations.init_db()
            for kind,value in cases:
                result=input_processing.analyze_url(value) if kind=="url" else input_processing.analyze_message(value)
                assert result["ml"] is not None
                sid=save_analysis(kind,value,result)
                record=db_operations.get_scan_detail(sid)
                assert record and record["result"]["risk_score"]==result["risk_score"]
                print(f'{kind}: {result["classification"]} ({result["risk_score"]}/100); inference and persistence verified')
            assert db_operations.get_stats()["total"]==4
            print("Audit passed. Original history was not changed.")
    finally:config.DB_PATH=original

if __name__=="__main__":run_audit()
