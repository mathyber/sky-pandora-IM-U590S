param(
    [int]$Instructions = 5000000,
    [int]$Seconds = 150,
    [string]$Out = "analysis/early-boot.json"
)
$ErrorActionPreference = "Stop"
$probePython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $probePython)) {
    throw "Create .venv and install requirements-emulator.txt first. See docs/EMULATION_PROGRESS_RU.md."
}
Push-Location $PSScriptRoot
try {
    & $probePython -m emulator.run --instructions $Instructions --seconds $Seconds --ram 0x100000:0x100000 --bootinfo-ram --early-irq --timer-setup --exceptions --slow-counter --watchdog --diagnostics --boot-config --boot-pboot --boot-reset --gpio-setup --out $Out
    $probeExitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $probeExitCode
