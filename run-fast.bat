@echo off
rem Fast-mode emulator window: ui-fastpath profile, click on the screen = tap, drag = swipe.
rem The snapshot button (under the screen) writes analysis\snapshots\*.snap; continue from one with --resume.
rem Extra arguments go to the viewer, e.g.:  run-fast.bat --resume path\to\snapshot.snap
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo .venv not found: create it and install requirements first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m emulator.viewer --profile ui-fastpath --fast --touch --instructions 4000000000 --seconds 86400 %*
if errorlevel 1 pause
