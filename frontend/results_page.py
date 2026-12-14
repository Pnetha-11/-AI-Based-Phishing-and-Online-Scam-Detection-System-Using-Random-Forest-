"""Selected persisted detection report, including legacy-record compatibility."""
from __future__ import annotations
import streamlit as st
from database import db_operations
from frontend import components
from frontend.data import detail_result,scan_label

def render():
    components.page_header("Detection intelligence report","Recorded classification, explainable evidence and recommended safety actions.","INVESTIGATION REPORT")
    try:
        rows=db_operations.get_history(limit=-1)
    except Exception as exc:st.error(f"Could not read detection records: {exc}");return
    if not rows:
        components.empty_state("No detection reports yet","Complete a security scan to create your first report.")
        st.button("Start a URL scan",on_click=components.navigate,args=("url",),type="primary",key="report_start");return
    ids=[r["scan_id"] for r in rows]
    selected=st.session_state.get("detail_scan")
    if selected not in ids:selected=ids[0]
    scan_id=st.selectbox("Detection record",ids,index=ids.index(selected),format_func=scan_label,key=f"report_selector_{selected}")
    detail=db_operations.get_scan_detail(scan_id)
    if not detail or not detail["result"]:
        st.warning("No result is available for this scan.");return
    result=detail_result(detail)
    with st.expander("Submitted evidence",icon=":material/description:"):
        st.code(detail["history"]["submitted_input"],language="text")
    if result.get("ocr"):
        with st.expander("Recorded OCR & QR extraction",icon=":material/document_scanner:"):
            st.code(result["ocr"]["text"],language="text")
            for code in result["ocr"].get("qr_codes",[]):st.code(code,language="text")
    components.render_result(result)
    st.button("Back to history",on_click=components.navigate,args=("history",),icon=":material/arrow_back:",key="report_back")
