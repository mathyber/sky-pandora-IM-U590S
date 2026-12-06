@echo off
rem Double-click: browse the phone's internal memory, preview pictures, download files.
rem Read-only. Close the remote touch window first: both use the same USB interface.
rem Setup and protocol: Pantech_IM-U590S_research.md, sections 2.2 and 2.6.
setlocal
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"
set "PYW=.venv\Scripts\pythonw.exe"

if not exist "%PY%" (
    echo Creating .venv ...
    python -m venv .venv || goto :fail
)

"%PY%" -c "import usb, libusb_package, PIL" 2>nul
if errorlevel 1 (
    echo Installing pyusb, libusb-package, pillow into .venv ...
    "%PY%" -m pip install -q pyusb libusb-package pillow || goto :fail
)

start "" "%PYW%" tools\phone_files.py
exit /b 0

:fail
echo.
echo Setup failed, see the messages above.
pause
exit /b 1
