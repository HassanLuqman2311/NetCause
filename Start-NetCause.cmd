@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Follow the Windows setup steps in README.md first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip check || goto :failed
".venv\Scripts\python.exe" -c "import flask, dpkt, yaml, reportlab, Evtx.Evtx" || goto :failed
echo Open http://127.0.0.1:5000/ in your browser. Press Ctrl+C to stop.
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto :failed
exit /b 0
:failed
echo Startup failed. Check the messages above.
pause
exit /b 1
