"""ScamShield 2.0: Streamlit shell for the existing Python detection system."""
from __future__ import annotations
from datetime import datetime,timezone
import html
import streamlit as st
import config
from database import db_operations
from frontend import components,dashboard,url_page,message_page,image_page,results_page,history_page,analytics_page,about_page,settings_page
from frontend.status import probe_components

st.set_page_config(page_title="ScamShield 2.0 | Threat Intelligence",page_icon="assets/favicon.png",layout="wide",initial_sidebar_state="auto",menu_items={})
try:
    db_operations.init_db()
except Exception as exc:
    st.error(f"Cannot initialize the local scan database: {exc}");st.stop()
components.load_css()

_PAGES={"overview":("Dashboard",":material/grid_view:",dashboard.render),"security":("Security overview",":material/security:",lambda:dashboard.render(security=True)),"url":("URL Scanner",":material/link:",url_page.render),"message":("Message Scam Detector",":material/chat:",message_page.render),"image":("Screenshot Analyzer",":material/image:",image_page.render),"results":("Security Reports",":material/description:",results_page.render),"history":("Scan History",":material/history:",history_page.render),"analytics":("Threat Analytics",":material/monitoring:",analytics_page.render),"about":("About ScamShield",":material/info:",about_page.render),"settings":("Settings",":material/settings:",settings_page.render)}
if st.session_state.get("current_page") not in _PAGES:st.session_state["current_page"]="overview"

with st.sidebar:
    components.markup('<div class="brand"><div class="brand-symbol">'+components.icon("shield")+'</div><div><div class="brand-title">ScamShield <span>2.0</span></div><div class="brand-sub">THREAT INTELLIGENCE</div></div></div>')
    components.markup('<div class="nav-label">Workspace</div>')
    for key in ("overview",):
        title,symbol,_=_PAGES[key]
        st.button(title,key=f"nav_{key}",icon=symbol,width="stretch",type="primary" if st.session_state["current_page"]==key else "secondary",on_click=components.navigate,args=(key,))
    components.markup('<div class="nav-label">Intelligence tools</div>')
    for key in ("url","message","image","history","analytics","results"):
        title,symbol,_=_PAGES[key]
        st.button(title,key=f"nav_{key}",icon=symbol,width="stretch",type="primary" if st.session_state["current_page"]==key else "secondary",on_click=components.navigate,args=(key,))
    components.markup('<div class="nav-label">System</div>')
    for key in ("settings","about"):
        title,symbol,_=_PAGES[key]
        st.button(title,key=f"nav_{key}",icon=symbol,width="stretch",type="primary" if st.session_state["current_page"]==key else "secondary",on_click=components.navigate,args=(key,))
    components.markup('<div class="workspace"><div class="avatar">'+components.icon("lock")+'</div><div><b>Local workspace</b><small>Private by default · SQLite</small></div></div>')

page=st.session_state["current_page"];title=_PAGES[page][0]

@st.fragment(run_every="60s")
def topbar():
    status=probe_components();all_ok=all(ok for ok,_ in status.values())
    now=datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC")
    components.markup(f'<div class="topbar"><div class="breadcrumb">Workspace &nbsp; / &nbsp; <b>{html.escape(title)}</b></div><div class="topbar-right"><span class="status-inline"><span class="dot {"" if all_ok else "warning"}"></span>{"Components verified" if all_ok else "Some components unavailable"}</span><time>{now}</time></div></div>')

topbar()

def _global_search():
    value=st.session_state.get("global_search","").strip()
    if value:components.navigate("history",hist_search=value)

with st.expander("Search, notifications & workspace",icon=":material/manage_search:"):
    st.text_input("Search scan history",key="global_search",placeholder="Scan ID, URL or message",on_change=_global_search)
    a,b=st.columns(2)
    with a:
        st.markdown("**Recent threat notifications**")
        try:
            alerts=db_operations.get_history(classification="Malicious",limit=3)
            if not alerts:st.caption("No malicious detections have been recorded.")
            for alert in alerts:st.caption(f'Scan #{alert["scan_id"]} · risk {alert["risk_score"]}/100 · {alert["created_at"]} UTC')
        except Exception:st.caption("Notifications unavailable while the database cannot be read.")
    with b:
        st.markdown("**Local workspace**");st.caption("No authenticated profile. Scans belong to this local SQLite workspace.")

try:
    _PAGES[page][2]()
except Exception as exc:
    st.error(f"This page could not complete its operation: {exc}")
    st.caption("Your stored scan history is not cleared by this error.")
