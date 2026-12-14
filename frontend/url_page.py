"""URL scanner connected to the original structural and ML pipeline."""
from __future__ import annotations
import streamlit as st
from backend import input_processing,url_features,brand_domain
from database import db_operations
from frontend import components
from frontend.data import save_analysis,scan_label
from utils.validation import is_valid_url

_EXAMPLE="http://paypal-secure-verify.tk/login/account"

def _example():
    st.session_state["url_input"]=_EXAMPLE
    components.reset_inputs("url_result","url_submitted")

def render():
    components.page_header("Intelligent URL threat scanner","Analyze suspicious website addresses and identify potential phishing indicators.","URL INTELLIGENCE")
    components.section("Analyze a website address")
    st.text_input("Website URL",key="url_input",placeholder="Paste a suspicious website URL here...")
    a,b,c=st.columns([2,1,1])
    analyze=a.button("Analyze URL",key="analyze_url",type="primary",icon=":material/radar:",width="stretch")
    b.button("Clear",key="clear_url",icon=":material/close:",on_click=components.reset_inputs,args=("url_input","url_result","url_submitted"),width="stretch")
    c.button("Use example",key="url_example",on_click=_example,width="stretch")
    components.security_notice("Submitted URLs are analyzed using available structural and detection features. The scanner does not automatically open the submitted website.")
    url=st.session_state.get("url_input","").strip()
    if analyze:
        components.reset_inputs("url_result","url_submitted")
        if not is_valid_url(url):
            st.error("Enter a valid http:// or https:// website address, up to 2,048 characters.");return
        try:
            progress=st.progress(0,text="Validating website address")
            with st.spinner("Analyzing URL structure and Random Forest evidence..."):
                progress.progress(20,text="Extracting URL features and model evidence")
                result=input_processing.analyze_url(url)
                result["url_features"]=url_features.extract_url_features(url)
                result["brand_findings"]=brand_domain.analyze_brands(url)
                progress.progress(75,text="Analysis complete · saving evidence")
            try:
                scan_id=save_analysis("url",url,result)
                st.toast(f"{scan_label(scan_id)} saved to history",icon=":material/check_circle:")
            except Exception as exc:
                st.warning(f"Analysis complete, but it could not be saved: {exc}")
            progress.progress(100,text="Analysis complete")
            st.session_state["url_result"]=result;st.session_state["url_submitted"]=url
        except Exception as exc:
            st.error(f"URL analysis failed: {exc}");return
    result=st.session_state.get("url_result")
    if result and st.session_state.get("url_submitted")==url:
        components.section("Threat analysis");components.render_result(result)
    else:
        components.empty_state("Ready for a URL analysis","No URL has been analyzed for the current input.","link")
