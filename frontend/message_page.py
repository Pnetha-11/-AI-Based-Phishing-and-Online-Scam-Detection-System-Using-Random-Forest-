"""Message intelligence with literal, backend-supported evidence highlights."""
from __future__ import annotations
import streamlit as st
import config
from backend import input_processing,social_engineering,brand_domain,rule_engine
from frontend import components
from frontend.data import save_analysis,scan_label
from utils.validation import validate_text

_EXAMPLES={"Choose an example":"","Bank OTP request":"URGENT: Your SBI account is blocked. Verify your OTP 483920 at http://sbi-verify.tk immediately.","Prize message":"Congratulations! You won $10,000. Claim your prize now at http://bit.ly/claim.","Everyday message":"Hi, your package has arrived. See you at lunch tomorrow!"}

def _use_example():
    choice=st.session_state.get("msg_example","")
    if choice in _EXAMPLES and _EXAMPLES[choice]:
        st.session_state["msg_input"]=_EXAMPLES[choice]
        components.reset_inputs("msg_result","msg_submitted")

def render():
    components.page_header("AI message intelligence","Identify fraudulent SMS, WhatsApp messages, email content and social engineering attempts.","MESSAGE ANALYSIS")
    st.selectbox("Example message",list(_EXAMPLES),key="msg_example",on_change=_use_example)
    text=st.text_area("Message content",key="msg_input",height=210,placeholder="Paste your suspicious message here...")
    st.caption(f"{len(text):,} / {config.MAX_TEXT_LEN:,} characters")
    a,b=st.columns([3,1])
    analyze=a.button("Analyze message",key="analyze_msg",type="primary",icon=":material/radar:",width="stretch")
    b.button("Clear",key="clear_msg",icon=":material/close:",on_click=components.reset_inputs,args=("msg_input","msg_result","msg_submitted","msg_example"),width="stretch")
    if analyze:
        components.reset_inputs("msg_result","msg_submitted")
        ok,error=validate_text(text)
        if not ok:st.error(error);return
        try:
            with st.spinner("Extracting TF-IDF features and analyzing scam indicators..."):
                result=input_processing.analyze_message(text.strip())
                result["social_findings"]=social_engineering.detect_social_engineering(text)
                result["brand_findings"]=brand_domain.analyze_brands(text)
                result["rule_findings"]=rule_engine.analyze_message_rules(text)["findings"]
            try:
                scan_id=save_analysis("message",text.strip(),result)
                st.toast(f"{scan_label(scan_id)} saved to history",icon=":material/check_circle:")
            except Exception as exc:
                st.warning(f"Analysis complete, but it could not be saved: {exc}")
            st.session_state["msg_result"]=result;st.session_state["msg_submitted"]=text.strip()
        except Exception as exc:
            st.error(f"Message analysis failed: {exc}");return
    result=st.session_state.get("msg_result")
    if result and st.session_state.get("msg_submitted")==text.strip():
        if any(f.get("evidence") for f in result["red_flags"]):
            components.section("Detected phrases","Literal evidence from the detection engines")
            components.markup('<div class="phrase-preview">'+components.highlight_evidence(text,result["red_flags"])+"</div>")
        components.section("Threat analysis");components.render_result(result)
    else:
        components.empty_state("Ready for message analysis","No detection has been run for the current message.","message")
    components.security_notice("Do not include real passwords, OTPs or bank details. Submitted message text is saved in your local scan history when analysis succeeds.")
