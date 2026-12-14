"""Screenshot OCR and QR extraction with explicit failure handling."""
from __future__ import annotations
import hashlib
import io
import re
import streamlit as st
from PIL import Image
import config
from backend import input_processing,ocr_engine,social_engineering,brand_domain
from frontend import components
from frontend.data import save_analysis,scan_label
from utils.validation import validate_image,validate_text

def _remove():
    st.session_state["upload_epoch"]=st.session_state.get("upload_epoch",0)+1
    components.reset_inputs("img_result","img_fingerprint","ocr_result")

def render():
    components.page_header("Visual scam intelligence","Analyze screenshots of suspicious messages, payment requests, phishing pages and advertisements.","VISUAL ANALYSIS")
    ready=ocr_engine.ocr_available()
    if not ready:
        st.warning("Tesseract OCR is unavailable. Install Tesseract and add it to PATH to enable screenshot analysis.")
    st.caption(f"PNG / JPG / JPEG · up to {config.MAX_IMAGE_SIZE_MB} MB · text and QR extraction")
    uploaded=st.file_uploader("Upload a screenshot",type=sorted(config.ALLOWED_IMAGE_TYPES),key=f'img_upload_{st.session_state.get("upload_epoch",0)}')
    if uploaded is None:
        components.empty_state("No screenshot selected","Upload an image to inspect its text and embedded QR content.","image");return
    ok,error=validate_image(uploaded)
    if not ok:st.error(error);return
    image_bytes=uploaded.getvalue()
    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.format not in ("JPEG","PNG"):
                raise ValueError("The file content must be a PNG or JPEG image.")
            if img.width*img.height>25_000_000:
                raise ValueError("Image exceeds the 25-megapixel processing limit.")
            img.verify()
    except Exception as exc:
        st.error(f"The image could not be opened: {exc}");return
    fingerprint=hashlib.sha256(image_bytes).hexdigest()
    a,b=st.columns([3,1])
    analyze=a.button("Analyze screenshot",key="analyze_img",type="primary",icon=":material/document_scanner:",disabled=not ready,width="stretch")
    b.button("Remove image",key="img_remove",icon=":material/close:",on_click=_remove,width="stretch")
    if analyze:
        components.reset_inputs("img_result","ocr_result","img_fingerprint")
        try:
            with st.spinner("Extracting image text and QR content..."):
                ocr=ocr_engine.extract_text(image_bytes)
            if not ocr["ok"]:
                st.error(ocr["error"]);return
            st.session_state["ocr_result"]=ocr;st.session_state["img_fingerprint"]=fingerprint
            payload="\n".join([ocr["text"]]+[str(q) for q in ocr.get("qr_codes",[]) if str(q) not in ocr["text"]]).strip()
            valid,error=validate_text(payload)
            if not valid:
                st.warning("No usable text or QR content was extracted." if not payload else error)
            else:
                with st.spinner("Analyzing extracted screenshot evidence..."):
                    result=input_processing.analyze_image_text(payload)
                    result["ocr"]={"text":ocr["text"],"qr_codes":ocr.get("qr_codes",[])}
                    result["extracted_urls"]=list(dict.fromkeys(re.findall(r"https?://[^\s]+|www\.[^\s]+",payload)))
                    result["social_findings"]=social_engineering.detect_social_engineering(payload)
                    result["brand_findings"]=brand_domain.analyze_brands(payload)
                try:
                    scan_id=save_analysis("image",payload,result)
                    st.toast(f"{scan_label(scan_id)} saved to history",icon=":material/check_circle:")
                except Exception as exc:
                    st.warning(f"Analysis complete, but it could not be saved: {exc}")
                st.session_state["img_result"]=result
        except Exception as exc:
            st.error(f"Screenshot analysis failed: {exc}")
    a,b=st.columns(2)
    with a:
        components.section("Screenshot preview");st.image(image_bytes,width="stretch")
    with b:
        components.section("Extracted intelligence")
        ocr=st.session_state.get("ocr_result") if st.session_state.get("img_fingerprint")==fingerprint else None
        if ocr:
            st.text_area("OCR text",value=ocr["text"],height=220,disabled=True,key=f"ocr_output_{fingerprint}")
            if ocr.get("qr_codes"):
                st.caption("Decoded QR content")
                for code in ocr["qr_codes"]:st.code(code,language="text")
            else:st.caption("No QR content was decoded in this image.")
        else:st.caption("No extraction has been run for this screenshot.")
    result=st.session_state.get("img_result")
    if result and st.session_state.get("img_fingerprint")==fingerprint:
        if result.get("extracted_urls"):
            with st.expander("Extracted URLs",icon=":material/link:"):
                for url in result["extracted_urls"]:st.code(url,language="text")
        components.section("Threat analysis");components.render_result(result)
    components.security_notice("Screenshots are processed locally. Extracted text and decoded QR content are saved to scan history; the original image is not stored.")
