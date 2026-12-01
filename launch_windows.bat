@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (set "PYTHON=python") else (set "PYTHON=py -3")
%PYTHON% -c "import sys; assert (3,11) <= sys.version_info[:2] <= (3,13), 'Install Python 3.11, 3.12 or 3.13 from python.org'"
if errorlevel 1 goto python_error
if not exist ".venv\Scripts\python.exe" (
    %PYTHON% -m venv .venv
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
if exist "C:\Program Files\Tesseract-OCR\tesseract.exe" set "PATH=C:\Program Files\Tesseract-OCR;%PATH%"
where tesseract >nul 2>nul
if errorlevel 1 echo NOTE: Install Tesseract OCR to enable screenshot analysis. URL and message scans remain available.
".venv\Scripts\python.exe" -m streamlit run app.py --server.address localhost --server.headless false
if errorlevel 1 goto failed
exit /b 0
:python_error
echo Install Python 3.11, 3.12 or 3.13 with Add Python to PATH enabled, then run this launcher again.
pause
exit /b 1
:failed
echo ScamShield could not start. Review the error above.
pause
exit /b 1
