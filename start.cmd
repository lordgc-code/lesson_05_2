@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv || goto fail
)
.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet" 2>nul || (
    .venv\Scripts\python.exe -m pip install -r requirements.txt || goto fail
)
.venv\Scripts\python.exe -X utf8 main.py %*
if errorlevel 1 goto fail
exit /b 0
:fail
pause
exit /b 1
