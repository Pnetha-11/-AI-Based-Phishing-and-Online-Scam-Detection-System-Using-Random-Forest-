"""SQLite-backed search, date filtering, pagination, export and confirmed deletion."""
from __future__ import annotations
import streamlit as st
import config
from database import db_operations
from frontend import components
from frontend.data import normalized_search,csv_export,scan_label

PAGE_SIZE=10

def _delete(scan_id):
    try:
        deleted=db_operations.delete_scan(scan_id)
        st.session_state["history_notice"]="Detection deleted." if deleted else "Detection no longer exists."
        if st.session_state.get("detail_scan")==scan_id:components.reset_inputs("detail_scan")
    except Exception as exc:st.session_state["history_notice"]=f"Deletion failed: {exc}"
    components.reset_inputs("pending_delete")

def _clear_all():
    try:
        n=db_operations.clear_history();st.session_state["history_notice"]=f"Deleted {n} recorded scan(s)."
    except Exception as exc:st.session_state["history_notice"]=f"Deletion failed: {exc}"
    components.reset_inputs("pending_clear_all","detail_scan")

def render():
    components.page_header("Detection history","Search, review and manage your locally stored scan records.","SCAN ARCHIVE")
    notice=st.session_state.pop("history_notice",None)
    if notice:st.info(notice)
    a,b,c=st.columns([2,1,1])
    search=a.text_input("Search by scan ID, URL or message",key="hist_search",placeholder="SCN-000008 or submitted content")
    input_type=b.selectbox("Input type",["All","url","message","image"],key="hist_type",format_func=lambda x:x.title())
    classification=c.selectbox("Classification",["All",config.CLASS_SAFE,config.CLASS_SUSPICIOUS,config.CLASS_MALICIOUS],key="hist_class")
    a,b,c=st.columns([1,1,1])
    start=a.date_input("From date",value=None,key="hist_from");end=b.date_input("To date",value=None,key="hist_to")
    newest=c.selectbox("Sort order",["Newest first","Oldest first"],key="hist_sort")=="Newest first"
    if start and end and start>end:st.error("The start date must be on or before the end date.");return
    try:
        rows=db_operations.get_history(input_type=input_type,search=normalized_search(search) or None,classification=classification,date_from=str(start) if start else None,date_to=str(end) if end else None,newest_first=newest,limit=-1)
        total=db_operations.get_stats()["total"]
    except Exception as exc:st.error(f"Could not read scan history: {exc}");return
    components.section("Recorded detections",f"{len(rows):,} matching · {total:,} total")
    if not rows:components.empty_state("No matching detections","Adjust the filters or run a security scan.")
    else:
        pages=max(1,(len(rows)+PAGE_SIZE-1)//PAGE_SIZE)
        page=int(st.number_input("Page",min_value=1,max_value=pages,value=1,step=1,key=f"hist_page_{len(rows)}_{pages}"))
        visible=rows[(page-1)*PAGE_SIZE:page*PAGE_SIZE]
        components.recent_scans_table(visible)
        st.caption(f"Page {page} of {pages}")
        for row in visible:
            a,b,c=st.columns([4,1,1])
            a.caption(scan_label(row["scan_id"]))
            b.button("View details",key=f'view_{row["scan_id"]}',icon=":material/open_in_new:",on_click=components.navigate,args=("results",),kwargs={"detail_scan":row["scan_id"]},width="stretch")
            c.button("Delete",key=f'del_{row["scan_id"]}',icon=":material/delete:",on_click=lambda sid=row["scan_id"]:st.session_state.update(pending_delete=sid),width="stretch")
        st.download_button("Export matching records",data=csv_export(rows),file_name="ScamShield-history.csv",mime="text/csv",icon=":material/download:",key="history_csv")
    pending=st.session_state.get("pending_delete")
    if pending is not None:
        st.warning(f"Permanently delete {scan_label(pending)} and its associated result? This cannot be undone.")
        a,b=st.columns(2)
        a.button("Confirm deletion",key="confirm_delete",type="primary",on_click=_delete,args=(pending,),width="stretch")
        b.button("Cancel deletion",key="cancel_delete",on_click=components.reset_inputs,args=("pending_delete",),width="stretch")
    if total:
        with st.expander("Archive management",icon=":material/delete_forever:"):
            st.button("Clear all history",key="clear_all",on_click=lambda:st.session_state.update(pending_clear_all=True))
            if st.session_state.get("pending_clear_all"):
                st.warning(f"This permanently deletes all {total} scans, their evidence and recommendations.")
                a,b=st.columns(2)
                a.button("Confirm clear all",key="confirm_clear",on_click=_clear_all,type="primary",width="stretch")
                b.button("Cancel",key="cancel_clear",on_click=components.reset_inputs,args=("pending_clear_all",),width="stretch")
