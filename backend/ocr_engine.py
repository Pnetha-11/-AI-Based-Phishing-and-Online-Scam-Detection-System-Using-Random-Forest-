"""Advanced OCR and QR-Code Detection Engine using OpenCV, Pytesseract, and Pillow."""
from __future__ import annotations

import io
import cv2
import numpy as np
from typing import Any
from PIL import Image

def ocr_available() -> bool:
    """Return True if pytesseract and Pillow are available and Tesseract is installed."""
    try:
        import pytesseract
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False

def extract_text(image_bytes: bytes) -> dict[str, Any]:
    """Preprocess image with OpenCV (grayscale, contrast, thresholding) and extract text via Tesseract."""
    if not ocr_available():
        return {
            "ok": False,
            "text": "",
            "qr_codes": [],
            "error": "Tesseract OCR is not installed or not available on system PATH."
        }

    try:
        # Load image with PIL, convert to numpy array for OpenCV
        pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        img_np = np.array(pil_img)

        # Convert RGB to BGR for OpenCV
        img_bgr = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)

        # 1. Grayscale conversion
        gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)

        # 2. Noise removal (bilateral filter preserves edges)
        denoised = cv2.bilateralFilter(gray, 9, 75, 75)

        # 3. Adaptive thresholding for binarization
        thresh = cv2.adaptiveThreshold(
            denoised, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY, 11, 2
        )

        # 4. QR Code detection and decoding
        qr_detector = cv2.QRCodeDetector()
        data, bbox, rectified_image = qr_detector.detectAndDecode(img_bgr)
        qr_codes = []
        if data:
            if isinstance(data, str):
                qr_codes.append(data)
            elif isinstance(data, (list, tuple)):
                qr_codes.extend([d for d in data if d])

        # Also check grayscale if not found
        if not qr_codes:
            data_g, _, _ = qr_detector.detectAndDecode(gray)
            if data_g:
                qr_codes.append(data_g)

        import pytesseract
        # Extract text from thresholded image
        text_thresh = pytesseract.image_to_string(thresh)
        # Fallback to denoised if threshold yields empty
        text = text_thresh.strip() if len(text_thresh.strip()) > 3 else pytesseract.image_to_string(denoised).strip()

        return {
            "ok": True,
            "text": text,
            "qr_codes": list(set(qr_codes)),
            "error": ""
        }

    except Exception as exc:
        return {
            "ok": False,
            "text": "",
            "qr_codes": [],
            "error": f"OCR extraction failed: {str(exc)}"
        }
