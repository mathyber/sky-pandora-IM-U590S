# Live window for a full boot run: phone screen, progress, stop reason and call chain.
# Example: .\run_viewer.ps1            (current full-boot profile)
#          .\run_viewer.ps1 -Scale 3 -Instructions 100000000
#          .\run_viewer.ps1 -Profile ui-fastpath
#          .\run_viewer.ps1 -Profile ui-fastpath -Resume analysis/ui-fastpath.snap -Instructions 340000000
param(
    [string]$Profile = "full-boot",
    [Nullable[long]]$Instructions = $null,
    [ValidateRange(1, 3)]
    [int]$Scale = 2,
    [long]$Every = 500000,
    [string]$Out = "analysis/viewer-last.json",
    [string]$NvDump = "",
    [string]$Resume = "",
    [string[]]$ResumeOptionChange = @()
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$viewerArgs = @("-m", "emulator.viewer", "--profile", $Profile, "--scale", "$Scale", "--every", "$Every", "--out", $Out)
if ($null -ne $Instructions) {
    $viewerArgs += @("--instructions", "$Instructions")
}
if ($NvDump) { $viewerArgs += @("--nv-dump", $NvDump) }
if ($Resume) { $viewerArgs += @("--resume", $Resume) }
foreach ($option in $ResumeOptionChange) {
    $viewerArgs += @("--resume-option-change", $option)
}
& $python @viewerArgs
