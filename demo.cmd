@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements-demo.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m cloudguard --open
if errorlevel 1 goto failed
exit /b 0
:failed
echo CloudGuard could not start. See the message above.
pause
exit /b 1
