from __future__ import annotations
import csv
import io
import sqlite3
import config
from backend import input_processing
from frontend.data import save_analysis,detail_result,csv_export,normalized_search,history_frame,risk_bands,daily_counts
from frontend.components import highlight_evidence

def test_total_urls_excludes_message_and_screenshot_scans():
    from frontend.data import count_url_scans
    assert count_url_scans([{"input_type":"url"},{"input_type":"message"},{"input_type":"image"},{"input_type":"url"}]) == 2

def test_persistence_read_update_delete(isolated_db):
    result=input_processing.analyze_url("http://paypal-secure-verify.tk/login/account")
    scan_id=save_analysis("url","http://paypal-secure-verify.tk/login/account",result)
    detail=isolated_db.get_scan_detail(scan_id)
    assert detail and detail["result"]["risk_score"]==81
    restored=detail_result(detail)
    assert restored["ml"]["scam_probability"]==result["ml"]["scam_probability"]
    assert len(restored["red_flags"])==len(result["red_flags"])
    conn=sqlite3.connect(str(config.DB_PATH))
    conn.execute("UPDATE scan_history SET submitted_input=? WHERE scan_id=?",("updated evidence",scan_id));conn.commit();conn.close()
    assert isolated_db.get_scan_detail(scan_id)["history"]["submitted_input"]=="updated evidence"
    assert isolated_db.delete_scan(scan_id)
    assert isolated_db.get_scan_detail(scan_id) is None
    assert isolated_db.get_stats()["total"]==0
    conn=sqlite3.connect(str(config.DB_PATH))
    for table in ("detection_results","red_flags","trust_signals","recommendations"):
        assert conn.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]==0
    conn.close()

def test_search_and_filters(isolated_db):
    result=input_processing.analyze_url("http://paypal-secure-verify.tk/login/account")
    sid=save_analysis("url","http://paypal-secure-verify.tk/login/account",result)
    assert len(isolated_db.get_history(search=normalized_search(f"SCN-{sid:06d}")))==1
    assert len(isolated_db.get_history(search="paypal"))==1
    assert len(isolated_db.get_history(classification="Malicious",input_type="url"))==1
    assert not isolated_db.get_history(classification="Safe")
    assert not isolated_db.get_history(input_type="message")
    assert not isolated_db.get_history(date_to="2000-01-01")
    assert len(isolated_db.get_history(search="' OR 1=1 --"))==0

def test_export_uses_actual_records_and_blocks_formulas(isolated_db):
    result=input_processing.analyze_message("Lunch tomorrow?")
    save_analysis("message","=HYPERLINK(\"http://bad.test\")",result)
    rows=isolated_db.get_history(limit=-1)
    parsed=list(csv.DictReader(io.StringIO(csv_export(rows).decode("utf-8-sig"))))
    assert len(parsed)==1
    assert parsed[0]["submitted_input"].startswith("'=")
    assert int(parsed[0]["risk_score"])==result["risk_score"]
    assert isolated_db.get_scan_detail(rows[0]["scan_id"])["history"]["submitted_input"].startswith("=")

def test_actual_analytics_counts(isolated_db):
    result=input_processing.analyze_url("http://paypal-secure-verify.tk/login/account")
    save_analysis("url","http://paypal-secure-verify.tk/login/account",result)
    frame=history_frame(isolated_db.get_history(limit=-1))
    assert risk_bands(frame)==[("Safe",0),("Suspicious",0),("Malicious",1)]
    assert daily_counts(frame)["scans"].sum()==1

def test_legacy_database_migration(tmp_path,monkeypatch):
    from database import db_operations
    path=tmp_path/"legacy.db"
    schema=config.SCHEMA_PATH.read_text().replace('    analysis_json   TEXT,                       -- optional rich evidence for new scans\n','')
    conn=sqlite3.connect(path);conn.executescript(schema)
    conn.execute("INSERT INTO scan_history(scan_id,input_type,submitted_input) VALUES(8,'url','https://example.com')")
    conn.execute("INSERT INTO detection_results(scan_id,risk_score,classification) VALUES(8,0,'Safe')");conn.commit();conn.close()
    monkeypatch.setattr(config,"DB_PATH",path);db_operations.init_db()
    detail=db_operations.get_scan_detail(8)
    assert detail and detail["result"]["analysis_json"] is None
    assert detail_result(detail)["risk_score"]==0

def test_literal_evidence_only_and_safe_html():
    rendered=highlight_evidence('URGENT <script>alert(1)</script> verify OTP',[{"evidence":"URGENT"},{"evidence":"OTP"}])
    assert '<script>' not in rendered
    assert rendered.count('<mark>')==2
    assert '<mark>verify</mark>' not in rendered
