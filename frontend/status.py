"""Availability probes: exercised components, not optimistic file checks."""
from __future__ import annotations
import streamlit as st
import config
from database.db_connection import managed_connection

@st.cache_data(ttl=60, show_spinner=False)
def probe_components():
    statuses = {}
    try:
        with managed_connection() as conn:
            conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()
            conn.execute("PRAGMA foreign_key_check").fetchall()
        statuses["SQLite database"] = (True, "Connected · local persistence")
    except Exception as exc:
        statuses["SQLite database"] = (False, str(exc))
    try:
        from backend import random_forest, url_features
        model = random_forest.predict_url(url_features.extract_url_features("https://example.com"))
        statuses["URL Random Forest"] = (model is not None, "Inference verified" if model else "Model missing · structural analysis available")
    except Exception as exc:
        statuses["URL Random Forest"] = (False, f"Inference unavailable: {exc}")
    try:
        from backend import random_forest
        model = random_forest.predict_text("Hello, meeting tomorrow.")
        statuses["Message Random Forest + TF-IDF"] = (model is not None, "Inference verified" if model else "Model/vectorizer missing · rule analysis available")
    except Exception as exc:
        statuses["Message Random Forest + TF-IDF"] = (False, f"Inference unavailable: {exc}")
    try:
        import pytesseract
        version = str(pytesseract.get_tesseract_version()).splitlines()[0]
        statuses["Tesseract OCR"] = (True, f"Executable verified · {version}")
    except Exception:
        statuses["Tesseract OCR"] = (False, "Install Tesseract and add it to PATH")
    try:
        import cv2
        detector = cv2.QRCodeDetector()
        import numpy as np
        detector.detectAndDecode(np.full((120,120,3), 255, dtype=np.uint8))
        statuses["OpenCV QR decoding"] = (True, f"Decoder verified · OpenCV {cv2.__version__}")
    except Exception as exc:
        statuses["OpenCV QR decoding"] = (False, str(exc))
    return statuses
