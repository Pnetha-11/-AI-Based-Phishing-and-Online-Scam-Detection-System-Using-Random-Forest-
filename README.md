# ScamShield 2.0

**AI-Based Phishing and Online Scam Detection System Using Random Forest.**

A redesigned, runnable **Python + Streamlit** local cybersecurity workspace with a professional light interface. The original Random Forest models, TF-IDF vectorizer, detection algorithms, datasets and SQLite history are retained. This is a downloadable Python project, **not a deployed Lovable web application**. The companion Lovable interface is an explicitly labeled archive preview; real detection runs in this application.

## Quick start — Windows

1. Extract the entire `ScamShield-2.0` folder.
2. Install **Python 3.11, 3.12 or 3.13** from https://www.python.org/downloads/ and select **Add Python to PATH**.
3. Install Tesseract OCR for Windows from https://github.com/UB-Mannheim/tesseract/wiki. Use its normal installation directory (`C:\Program Files\Tesseract-OCR`) or add the executable to PATH.
4. Double-click **launch_windows.bat**. It creates a virtual environment, installs pinned dependencies and opens Streamlit on localhost.

URL/message scans work without Tesseract. Screenshot scans need Tesseract; actual availability is shown in Settings. The launcher recognizes the standard Tesseract directory. No cloud account or API keys are needed.

## Manual start — Windows, Linux or macOS

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address localhost
```

Linux OCR: `sudo apt install tesseract-ocr`. macOS OCR: `brew install tesseract`. OpenCV is the headless package; the app needs no desktop OpenCV windows.

## Screens and functionality

- **Dashboard:** genuine all-time metrics, separate URL scan count, scanner shortcuts, distribution and recent detections.
- **URL scanner:** validation, existing Random Forest and URL/brand analysis, circular risk score, technical evidence, clear/example controls. Scanned websites are never opened or resolved.
- **Message analyzer:** real TF-IDF/Random Forest inference, rule/social/brand findings, examples, character count and literal evidence highlights.
- **Screenshot analyzer:** native drag-and-drop upload, image validation/preview/removal, Tesseract OCR, actual OpenCV QR decoding, extracted URL display and the original message analysis pipeline.
- **Security Reports:** select a persisted report; review original input, saved evidence, extraction, confidence and recommendations; download JSON.
- **Scan History:** ID/content search, classification/type/date filters, sorting, 10-row pagination, selected detail view, confirmed individual/bulk deletion and CSV export.
- **Threat Analytics:** real database-derived distributions, percentages, date filters, daily activity and CSV reports. Trend lines require scans on at least two days.
- **About ScamShield:** implemented architecture, methods, technology and limitations.
- **Settings:** real database/inference/OCR/QR readiness probes, versions and limits.

Navigation uses Streamlit callbacks and its native collapsible sidebar. The header shows UTC date/time (refreshes every minute). Global history search, recent malicious detections and local workspace information are in the expandable top control. There is no fabricated authenticated user or cloud account. The interface uses a single consistent light theme, white surfaces, navy typography, subtle blue accents and semantic status colors. No theme toggle is included.

## Data and compatibility

`database/phishing_detection.db` includes the **one existing scan** from the uploaded project, with its original ID, timestamp and related evidence. The packaged database is rebuilt from a credential-filtered export to eliminate deleted-page residue. No test scans are included.

The original five tables remain intact. `init_db()` adds an optional `analysis_json` column for rich reports without removing older records or breaking existing `save_scan()` callers. New reports preserve ML probability, risk breakdown and available structural/extraction data. Old reports show only what was originally recorded; absent details are never reconstructed as historical evidence.

Screenshot bytes are not persisted; extracted text and decoded QR content are. CSV exports protect against spreadsheet formula injection. Submitted text is escaped before HTML rendering. Keep the database private and use localhost; this project has no multi-user authentication or authorization and is not suitable for an unprotected public deployment.

## Models and risk assessment

Supplied models were serialized with **scikit-learn 1.6.1**, so that exact version is pinned. Only load trusted local pickle/model files; replacing them with untrusted files can execute code. Do not retrain just to launch the app.

The supplied training datasets are **small, synthetic demonstration datasets**. No production accuracy is claimed. Confidence describes a model prediction, not validated real-world accuracy.

Original risk scoring is preserved: each of URL, rule, brand and social evidence groups is capped at 25 points. With a model, probability contributes up to 60 points and evidence contributes `int(evidence × 0.6)`. Without a model, risk is evidence × 2. Final score is clamped to 0–100.

| Score | Classification |
|---|---|
| 0–29 | Safe |
| 30–69 | Suspicious |
| 70–100 | Malicious |

HTTPS is a structural trust signal, **not a legitimacy guarantee**. The brand detector is a small heuristic, not comprehensive public-suffix/ownership verification. Empty/failed OCR does not create a detection. Submitted decoded QR content is passed through the existing message pipeline, not visited.

## Tests

```bash
python -m pytest tests -q
python tests/audit_stage2.py
```

Tests use temporary databases and do not alter your history. OCR/QR integration tests require Tesseract on PATH. See **TEST_RESULTS.md** for the executed checks and remaining platform-specific limitations.

## Structure

```text
app.py                       # application shell and callback navigation
frontend/                    # all pages, shared components, data and status probes
assets/style.css             # semantic visual tokens, responsive styles and animations
.streamlit/config.toml       # Streamlit dark theme and upload settings
backend/                     # existing detection engines
models/                      # original trained models/vectorizer
training/                    # original synthetic training tools (optional)
dataset/                     # original datasets
database/                    # SQLite schema, operations and retained history
utils/                       # validation and security helpers
tests/                       # real inference, persistence and UI flow tests
launch_windows.bat           # portable Windows entry point
```

## Changes to the backend

The only detection-code fix is a missing `import re` in `backend/brand_domain.py`, which previously raised a `NameError`. Detection formulas and saved model files are unchanged. The original audit script had a syntax error and a developer-specific Windows path; it is now portable and isolated from user history. Dependency updates resolve the original Streamlit API mismatch and match the supplied model version.

Advisory tool only: do not use it as a replacement for browser protections or official fraud reporting.
