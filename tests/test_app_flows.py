"""Streamlit's real widget engine, using temporary scan history."""
from __future__ import annotations
from pathlib import Path
from streamlit.testing.v1 import AppTest
from database import db_operations
from frontend.status import probe_components

APP=Path(__file__).resolve().parents[1]/"app.py"

def click_key(app,key):
    app.button(key=key).click().run(timeout=60)
    assert not app.exception
    assert not app.error
    return app

def test_url_navigation_clear_and_history_delete(isolated_db):
    probe_components.clear()
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    assert not app.exception
    click_key(app,"start_scan")
    app.text_input(key="url_input").set_value("http://paypal-secure-verify.tk/login/account")
    click_key(app,"analyze_url")
    assert isolated_db.get_stats()["total"]==1
    result=app.session_state["url_result"]
    assert result["risk_score"]==81
    click_key(app,"clear_url")
    assert app.text_input(key="url_input").value==""
    assert "url_result" not in app.session_state
    click_key(app,"nav_history")
    sid=result["scan_id"]
    click_key(app,f"view_{sid}")
    assert app.session_state["detail_scan"]==sid
    click_key(app,"report_back")
    click_key(app,f"del_{sid}")
    assert isolated_db.get_stats()["total"]==1  # deletion requires confirmation
    click_key(app,"cancel_delete")
    assert isolated_db.get_stats()["total"]==1
    click_key(app,f"del_{sid}")
    click_key(app,"confirm_delete")
    assert isolated_db.get_stats()["total"]==0

def test_message_example_and_clear(isolated_db):
    probe_components.clear()
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    click_key(app,"nav_message")
    app.selectbox(key="msg_example").set_value("Bank OTP request").run()
    assert "OTP" in app.text_area(key="msg_input").value
    click_key(app,"analyze_msg")
    assert app.session_state["msg_result"]["ml"] is not None
    assert isolated_db.get_stats()["total"]==1
    click_key(app,"clear_msg")
    assert app.text_area(key="msg_input").value==""
    assert "msg_result" not in app.session_state

def test_every_page_renders_empty_history(isolated_db):
    probe_components.clear()
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    for key in ["nav_url","nav_message","nav_image","nav_results","nav_history","nav_analytics","nav_about","nav_settings","nav_overview"]:
        click_key(app,key)
        assert not app.error

def test_global_search_and_metric_navigation(isolated_db):
    probe_components.clear()
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    click_key(app,"stat_malicious")
    assert app.session_state["hist_class"]=="Malicious"
    assert app.session_state["current_page"]=="history"
    app.text_input(key="global_search").set_value("paypal").run()
    assert app.session_state["hist_search"]=="paypal"

def test_clear_all_requires_confirmation(isolated_db):
    from backend import input_processing
    from frontend.data import save_analysis
    save_analysis("message","Lunch tomorrow?",input_processing.analyze_message("Lunch tomorrow?"))
    app=AppTest.from_file(str(APP),default_timeout=60).run()
    click_key(app,"nav_history");click_key(app,"clear_all")
    assert isolated_db.get_stats()["total"]==1
    click_key(app,"cancel_clear")
    assert isolated_db.get_stats()["total"]==1
    click_key(app,"clear_all");click_key(app,"confirm_clear")
    assert isolated_db.get_stats()["total"]==0
