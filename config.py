"""Global configuration for the Phishing & Scam Detection System.

All tunable settings live here so the rest of the codebase never hardcodes
paths, thresholds or limits. Thresholds are project defaults and can be
re-evaluated during testing (see Stage 3+).
"""
from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

FRONTEND_DIR = BASE_DIR / "frontend"
BACKEND_DIR = BASE_DIR / "backend"
DATABASE_DIR = BASE_DIR / "database"
MODELS_DIR = BASE_DIR / "models"
DATASET_DIR = BASE_DIR / "dataset"
TRAINING_DIR = BASE_DIR / "training"
UTILS_DIR = BASE_DIR / "utils"
ASSETS_DIR = BASE_DIR / "assets"

DB_PATH = DATABASE_DIR / "phishing_detection.db"
SCHEMA_PATH = DATABASE_DIR / "schema.sql"

# Trained artefacts (produced in later stages; may not exist yet in Stage 1).
URL_MODEL_PATH = MODELS_DIR / "random_forest_url.pkl"
TEXT_MODEL_PATH = MODELS_DIR / "random_forest_text.pkl"
TFIDF_VECTORIZER_PATH = MODELS_DIR / "tfidf_vectorizer.pkl"

STYLE_PATH = ASSETS_DIR / "style.css"

# ---------------------------------------------------------------------------
# Application metadata
# ---------------------------------------------------------------------------
APP_TITLE = "AI-Based Phishing & Online Scam Detection System"
APP_SUBTITLE = "Random Forest + Hybrid Rule-Based Analysis"
APP_VERSION = "2.0.0"

# ---------------------------------------------------------------------------
# Risk classification thresholds (0-100). Configurable.
# ---------------------------------------------------------------------------
SAFE_MAX = 29          # 0-29  -> Safe
SUSPICIOUS_MAX = 69    # 30-69 -> Suspicious
# 70-100 -> Malicious

CLASS_SAFE = "Safe"
CLASS_SUSPICIOUS = "Suspicious"
CLASS_MALICIOUS = "Malicious"

# ---------------------------------------------------------------------------
# Upload / input limits
# ---------------------------------------------------------------------------
MAX_IMAGE_SIZE_MB = 10
ALLOWED_IMAGE_TYPES = {"jpg", "jpeg", "png"}
MAX_TEXT_LEN = 10_000
MAX_URL_LEN = 2_048

# ---------------------------------------------------------------------------
# Brand reference list (configurable). Used by the brand-domain engine.
# Format: canonical brand -> list of legitimate root domains.
# ---------------------------------------------------------------------------
LEGITIMATE_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "instagram.com", "whatsapp.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "paytm": ["paytm.in"],
    "phonepe": ["phonepe.com"],
    "flipkart": ["flipkart.com"],
    "linkedin": ["linkedin.com"],
}

# TLDs / patterns that are common in throwaway phishing domains.
SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".work", ".gq", ".tk", ".ml", ".cf"}