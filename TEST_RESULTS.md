# ScamShield light redesign verification

Verified on Linux with Python 3.13, Streamlit 1.51.0 and scikit-learn 1.6.1.

- 32 Python tests passed: preserved model outputs and thresholds, validation limits, OCR/QR extraction, SQLite reads/writes/update/delete, foreign-key cascades, legacy compatibility, safe exports, navigation and confirmation behavior.
- Browser verification visited all nine visible navigation pages.
- Real URL scan: `http://paypal-secure-verify.tk/login/account` returned original risk 81/100, Malicious.
- Real message scan returned risk 82/100 with matched evidence.
- Real screenshot upload returned risk 89/100; OCR included OTP text and the original QR URL was decoded.
- New records were read back through history, then all three browser test scans were removed using confirmed UI deletion. Original scan ID 8 remains unchanged.
- Desktop and 390px mobile layouts checked. Native collapsible navigation is retained.
- The companion web preview passed all nine routes, search/filter behavior, JSON report download, mobile navigation and the explicit unavailable-Python state. It creates no simulated detections.

The supplied models emit scikit-learn's feature-name warning for array-based URL inference, matching the original pipeline. It is not a runtime failure. Model files and algorithms were not retrained or replaced.

## Remaining environment requirements

Install Python 3.11–3.13 and the pinned requirements on your computer. Install Tesseract and add it to PATH for screenshot analysis. The included Windows launcher was inspected but cannot be executed in this Linux environment. This is a local Python application, not a production-hosted detection service. The supplied synthetic training data does not establish real-world accuracy.
