@echo off
rem Rust emulator window (ui-fastpath, turbo, realtime): boots from scratch in about a minute.
rem Click on the screen = tap, drag = swipe; the LED panel under the screen is the jewel-box pad
rem (click = tap, draw a letter = gesture). Side keys on the drawn body or keys 1-4: Home/camera
rem 0x1E, volume+ 0x1C, volume- 0x1D, End/power; 5 = camera cover switch. After the backlight timeout the touch is
rem locked: press End (4) first. Taps work once the home screen (USIM screen without a SIM) has settled.
rem F5 saves a snapshot to rust\snapshots\quick.snap, F9 loads it; when that file exists the window
rem starts from it (--boot starts from reset). Snapshots hold NV data: never commit them.
rem The invented SK Telecom USIM is in the slot (docs\UIM_CARD_PROBE_RU.md); button 6 flips it and restarts, --no-sim boots empty.
rem Options: --exact (trace-equivalent to the Python fast mode, slower), --no-realtime, --scale 1.5
cd /d "%~dp0rust"
cargo build --release
if errorlevel 1 (
  pause
  exit /b 1
)
start "" "target\release\skyemu.exe" %*
