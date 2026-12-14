"""Accurate local system status and application settings."""
from __future__ import annotations
import html
import sys
import streamlit as st
import config
from frontend import components
from frontend.status import probe_components

def render():
    components.page_header("Settings","Application information and verified local component availability.","WORKSPACE SETTINGS")
    components.section("Appearance")
    st.write("ScamShield light · security workspace")
    st.caption("Appearance is consistent across the application.")
    components.section("Application information")
    a,b,c=st.columns(3)
    a.metric("ScamShield version",config.APP_VERSION);b.metric("Python",sys.version.split()[0]);c.metric("Streamlit",st.__version__)
    st.caption("Local workspace · no user login, cloud sync or background website browsing")
    components.section("System components","Verified by load or execution probes")
    if st.button("Refresh system checks",icon=":material/refresh:",key="refresh_status"):
        probe_components.clear()
    for name,(ok,detail) in probe_components().items():
        components.markup(f'<div class="component-row"><div><b>{html.escape(name)}</b><small>{html.escape(detail)}</small></div>{components.badge_html("Available" if ok else "Unavailable")}</div>')
        st.caption("Operational" if ok else "Unavailable / action required")
    components.section("Storage & processing limits")
    st.write(f"SQLite file: {config.DB_PATH.name}")
    st.write(f"URL: {config.MAX_URL_LEN:,} characters · Message: {config.MAX_TEXT_LEN:,} characters · Image: {config.MAX_IMAGE_SIZE_MB} MB")
    st.caption("Images must also be at most 25 megapixels. Original screenshots are not stored. Extracted content and submitted URLs/messages are stored locally.")
    components.section("Risk bands")
    st.write(f"Safe: 0–{config.SAFE_MAX} · Suspicious: {config.SAFE_MAX+1}–{config.SUSPICIOUS_MAX} · Malicious: {config.SUSPICIOUS_MAX+1}–100")
    components.security_notice("Scan content may be sensitive. Keep the SQLite file private and run the app on localhost. Review and delete stored submissions from Detection history.")
