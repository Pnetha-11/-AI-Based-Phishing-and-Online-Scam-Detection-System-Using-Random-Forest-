"""ScamShield overview and security dashboard."""
from __future__ import annotations
import streamlit as st
from database import db_operations
from frontend import components,analytics_page
from frontend.data import history_frame,scan_label,count_url_scans

def render(security=False):
    if security:
        components.page_header("Security dashboard","A live view of recorded threat classifications and recent detection activity.","SECURITY OPERATIONS")
    else:
        components.markup('<section class="welcome"><div><div class="eyebrow">SCAMSHIELD 2.0 / SECURITY WORKSPACE</div><h1>Welcome to your security dashboard.</h1><p>Your latest scans, threat insights and investigations, in one place.</p></div><div class="welcome-tag"><span class="dot"></span>Local processing · private workspace</div></section>')
        a,b,spacer=st.columns([1.1,1.2,2.5])
        a.button("Start security scan",type="primary",icon=":material/radar:",on_click=components.navigate,args=("url",),width="stretch",key="start_scan")
        b.button("Explore threat analytics",icon=":material/monitoring:",on_click=components.navigate,args=("analytics",),width="stretch",key="explore_analytics")
    components.section("Security overview","Actual SQLite records · all time")
    try:
        stats=db_operations.get_stats();rows=db_operations.get_history(limit=-1)
        stats["urls"]=count_url_scans(rows)
    except Exception as exc:
        st.error(f"The database could not be read: {exc}");return
    components.statistics(stats)
    if not security:
        components.section("Quick scan","Choose what you want to investigate")
        for col,args in zip(st.columns(3),[("link","URL scanner","Inspect suspicious website addresses, structural red flags and brand-domain inconsistencies.","url"),("message","Message analyzer","Identify credential requests, payment manipulation and social engineering in messages.","message"),("image","Screenshot analyzer","Extract visible text and QR content from screenshots, then analyze the evidence.","image")]):
            with col:components.detection_card(*args)
    components.section("Threat overview","Actual recorded classifications")
    if rows:
        frame=history_frame(rows)
        a,b=st.columns(2)
        with a:
            components.section("Detection distribution");analytics_page.distribution(frame,"dashboard_class")
        with b:
            components.section("Scanning activity");analytics_page.trend(frame,"dashboard_trend")
        if security:
            a,b=st.columns(2)
            with a:
                components.section("Risk classification");analytics_page.risk_distribution(frame,"security_risk")
            with b:
                components.section("Input types");analytics_page.type_distribution(frame,"security_types")
    else:
        components.empty_state("No threat data yet","Charts will show your actual detections after your first scan.","activity")
    components.section("Recent scan activity","Latest 5 scans · UTC")
    recent=rows[:5];components.recent_scans_table(recent)
    if recent:
        a,b=st.columns([3,1])
        choice=a.selectbox("Select a detection",[r["scan_id"] for r in recent],format_func=scan_label,key="recent_choice",label_visibility="collapsed")
        b.button("View details",key="recent_view",icon=":material/open_in_new:",on_click=components.navigate,args=("results",),kwargs={"detail_scan":choice},width="stretch")
    st.button("Open detection history",key="dashboard_history",on_click=components.navigate,args=("history",),icon=":material/history:")
