@echo off
rem Fast-mode emulator window: ui-fastpath profile, click on the screen = tap, drag = swipe.
rem Buttons 0x1c (volume up), 0x1d (volume down), 0x1e (Home/camera) and End (right column) press the keys (150 ms).
rem The LED panel under the screen is the jewel-box touch pad: click = tap, draw a letter (C, D, M, P, T) = gesture.
rem After the backlight timeout the touch is locked: press End (or a side key) first.
rem "Shtorka (hold)" flips the camera cover switch (GPIO 41): up = hold screen, down = normal.
rem The snapshot button (right column) writes analysis\snapshots\*.snap; continue from one with --resume.
rem Extra arguments go to the viewer, e.g.:  run-fast.bat --resume path\to\snapshot.snap
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo .venv not found: create it and install requirements first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m emulator.viewer --profile ui-fastpath --fast --touch --instructions 4000000000 --seconds 86400 %*
if errorlevel 1 pause
