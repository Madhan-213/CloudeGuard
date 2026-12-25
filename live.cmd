@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m cloudguard --live --open --port 8766
if errorlevel 1 goto failed
exit /b 0
:failed
echo CloudGuard could not start. Check the message above or run demo.cmd for sample data.
pause
exit /b 1
