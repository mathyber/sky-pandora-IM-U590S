@echo off
rem Double-click: install the Pantech IM-U590S USB driver packages (asks for admin).
rem To remove them: install.bat -Uninstall
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
