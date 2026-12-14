"""Academic project overview describing implemented methods honestly."""
from __future__ import annotations
import html
import streamlit as st
from frontend import components
from frontend.status import probe_components

def render():
    components.page_header("About ScamShield","AI-Based Phishing and Online Scam Detection System Using Random Forest.","PROJECT RESEARCH")
    components.section("Project overview")
    st.write("ScamShield unifies URL, message and screenshot analysis into an explainable risk assessment. It combines Random Forest inference with structural features, rule-based signals, brand-domain consistency and social engineering evidence.")
    a,b=st.columns(2)
    with a:
        components.section("Problem statement")
        st.write("Phishing messages exploit urgency, authority and trust across websites, SMS, WhatsApp and email. A single verdict often hides the evidence needed for an informed decision.")
    with b:
        components.section("Proposed solution")
        st.write("A local intelligence workspace that examines suspicious inputs without opening scanned websites, produces a bounded risk score and preserves evidence with actionable recommendations.")
    components.section("System architecture","Implemented processing workflow")
    steps=[("Input validation","URL, message or image"),("Input-type routing","Dedicated analysis pipelines"),("URL / text / image processing","Parsing or local OCR + QR"),("Feature extraction","URL structure or TF-IDF"),("Random Forest classification","Model probability when available"),("Rule-based analysis","Credential, payment & urgency"),("Brand-domain analysis","Look-alike domain evidence"),("Social engineering","Persuasion and threat signals"),("Hybrid risk assessment","Bounded model + evidence score"),("Explainable results","Risk score and classification"),("Recommended actions","Classification-specific guidance"),("SQLite history","Stored results and evidence")]
    components.markup('<div class="architecture">'+''.join(f'<div class="arch-step"><span>{i:02d} →</span><b>{html.escape(title)}</b><small>{html.escape(copy)}</small></div>' for i,(title,copy) in enumerate(steps,1))+'</div>')
    st.caption("URL analysis uses URL/brand features; message analysis uses TF-IDF, rules, brands and social engineering. Images feed decoded text/QR content to the message pipeline. Unavailable models are not represented as working.")
    components.section("Detection methodology")
    descriptions={
        "Random Forest classification":"Two saved ensembles estimate scam probability for URL features and TF-IDF message vectors. Prediction confidence is not measured production accuracy.",
        "TF-IDF feature extraction":"The saved vectorizer transforms message text into sparse weighted features, using the same vocabulary as training.",
        "OCR and QR processing":"Tesseract extracts image text after OpenCV grayscale, denoising and adaptive thresholding. OpenCV attempts to decode QR content. Failed or empty extraction does not produce a successful scan.",
        "Brand-domain consistency":"Compares supported brand mentions and linked hostnames against a configured domain reference. Its heuristic is not an exhaustive public-suffix or brand-ownership verification service.",
        "Social engineering detection":"Pattern-based indicators identify urgency, financial pressure, fear, credential requests, prizes and authority claims. Literal matched phrases support highlighting.",
        "Explainable risk assessment":"Each evidence category is capped at 25 points. Model probability contributes up to 60 points; evidence contributes 60% of capped points. Without a model, evidence is doubled. Scores 0–29 are Safe, 30–69 Suspicious, and 70–100 Malicious.",
    }
    for title,copy in descriptions.items():
        with st.expander(title):st.write(copy)
    components.section("Technologies used")
    components.markup(''.join(f'<span class="chip">{name}</span>' for name in ["Python","Streamlit","scikit-learn","Random Forest","TF-IDF","SQLite","Plotly","Pandas","NumPy","Pillow","Tesseract","OpenCV"]))
    components.section("Verified component availability")
    for name,(ok,detail) in probe_components().items():
        st.write(f'{name}: {"Available" if ok else "Unavailable"}');st.caption(detail)
    st.warning("Academic demonstration, not a production security guarantee. The supplied training datasets are small and synthetic. No real-world model accuracy is claimed. OCR depends on installed software and image quality.")
