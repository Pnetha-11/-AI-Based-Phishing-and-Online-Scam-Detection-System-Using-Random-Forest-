from __future__ import annotations
import io
import socket
from unittest.mock import patch
import cv2
import numpy as np
import pytest
from PIL import Image,ImageDraw,ImageFont
from backend import input_processing,random_forest,ocr_engine,risk_scoring,brand_domain
from utils.validation import validate_text,is_valid_url,validate_image

@pytest.mark.parametrize("score,expected",[(0,"Safe"),(29,"Safe"),(30,"Suspicious"),(69,"Suspicious"),(70,"Malicious"),(100,"Malicious")])
def test_risk_bands(score,expected):
    assert risk_scoring.compute_risk(score/60)["classification"]==expected

@pytest.mark.parametrize("kind,input",[("url","http://paypal-secure-verify.tk/login/account"),("message","URGENT: Your SBI bank account is blocked. Verify your OTP at http://sbi-verify.tk immediately.")])
def test_real_model_prediction(kind,input):
    result=input_processing.analyze_url(input) if kind=="url" else input_processing.analyze_message(input)
    assert result["ml"] is not None
    assert 0<=result["ml"]["scam_probability"]<=1
    assert 0<=result["risk_score"]<=100
    assert result["red_flags"]
    assert result["recommendations"]

def test_original_url_output_unchanged():
    result=input_processing.analyze_url("http://paypal-secure-verify.tk/login/account")
    assert result["risk_score"]==81
    assert result["classification"]=="Malicious"

def test_url_never_opens_target():
    with patch.object(socket,"create_connection",side_effect=AssertionError("Target must not be opened")),patch.object(socket,"getaddrinfo",side_effect=AssertionError("Target must not be resolved")):
        result=input_processing.analyze_url("http://paypal-secure-verify.tk/login/account")
    assert result["risk_score"]==81

def test_brand_engine_runs_and_returns_evidence():
    flags=brand_domain.analyze_brands("http://paypal-verify.tk/login")
    assert flags and flags[0]["evidence"]=="paypal-verify.tk"

def test_safe_url_real_inference():
    result=input_processing.analyze_url("https://www.google.com/search?q=hello")
    assert result["classification"]=="Safe"
    assert result["trust_signals"]

def test_no_model_uses_real_rules(monkeypatch):
    monkeypatch.setattr(random_forest,"predict_text",lambda text:None)
    result=input_processing.analyze_message("URGENT: your bank is blocked; send your OTP and payment immediately.")
    assert result["ml"] is None
    assert result["breakdown"]["evidence_points"]>0
    assert result["risk_score"]>0

def test_empty_text_rejected():
    assert validate_text("   ")[0] is False

def test_message_limit():
    assert validate_text("x"*10_000)[0] is True
    assert validate_text("x"*10_001)[0] is False

def test_invalid_url():
    assert is_valid_url("javascript:alert(1)") is False
    assert is_valid_url("not-a-url") is False

def test_url_length_limit():
    base="https://example.com/"
    assert is_valid_url(base+"x"*(2048-len(base))) is True
    assert is_valid_url(base+"x"*(2049-len(base))) is False

def test_upload_limits():
    class Upload:
        name="capture.png"
        size=10*1024*1024
    assert validate_image(Upload())[0]
    Upload.size+=1
    assert not validate_image(Upload())[0]
    Upload.name="capture.exe"
    assert not validate_image(Upload())[0]

def make_screenshot():
    image=Image.new("RGB",(1100,560),"white")
    draw=ImageDraw.Draw(image)
    try:font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",30)
    except OSError:
        try:font=ImageFont.truetype("DejaVuSans.ttf",30)
        except OSError:font=ImageFont.load_default(size=30)
    draw.text((30,35),"URGENT: Your bank account is blocked.",font=font,fill="black")
    draw.text((30,90),"Verify your OTP immediately.",font=font,fill="black")
    draw.text((30,145),"http://paypal-secure-verify.tk/login/account",font=font,fill="black")
    qr=cv2.QRCodeEncoder_create().encode("http://paypal-secure-verify.tk/login/account")
    qr=cv2.copyMakeBorder(qr,4,4,4,4,cv2.BORDER_CONSTANT,value=255)
    qr=cv2.resize(qr,None,fx=7,fy=7,interpolation=cv2.INTER_NEAREST)
    image.paste(Image.fromarray(qr),(30,220))
    output=io.BytesIO();image.save(output,format="PNG");return output.getvalue()

def test_real_ocr_and_qr():
    assert ocr_engine.ocr_available()
    result=ocr_engine.extract_text(make_screenshot())
    assert result["ok"]
    assert "OTP" in result["text"]
    assert "http://paypal-secure-verify.tk/login/account" in result["qr_codes"]
    analysis=input_processing.analyze_image_text(result["text"])
    assert analysis["ml"] is not None
    assert analysis["risk_score"]>0

def test_failed_ocr_is_not_success():
    result=ocr_engine.extract_text(b"not an image")
    assert result["ok"] is False
    assert result["text"]==""
    assert result["qr_codes"]==[]
