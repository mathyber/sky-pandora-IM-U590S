# Installs the two INF-only driver packages for the Pantech IM-U590S so that Windows
# binds the phone by itself on any USB port: usbccgp on 10A9:1103 and WinUSB on MI_03.
#
# INF-only packages still need a signed catalog on x64. This script:
#   1. builds pantech_usb.cat with makecat (Windows SDK) in a temp folder;
#   2. signs it with a fresh self-signed certificate;
#   3. trusts that certificate (LocalMachine Root + TrustedPublisher) and deletes its
#      private key, so nothing else can ever be signed with it;
#   4. installs both packages with pnputil.
# No third-party binaries: the packages only reference Microsoft's usb.inf / winusb.inf.
#
#   .\install.ps1              install (asks for administrator rights)
#   .\install.ps1 -Uninstall   remove the packages and the certificate
param([switch]$Uninstall, [switch]$NoPause)

$ErrorActionPreference = "Stop"
$Subject = "CN=sky-pantech local driver signing (IM-U590S)"
$Provider = "sky-pantech"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($Uninstall) { $argList += "-Uninstall" }
    if ($NoPause) { $argList += "-NoPause" }
    $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList $argList
    exit $p.ExitCode
}

$log = Join-Path $env:TEMP "pantech-usb-install.log"
Start-Transcript -Path $log -Force | Out-Null
$code = 0
try {
    # Old packages and certificates from earlier runs.
    Get-WindowsDriver -Online | Where-Object { $_.ProviderName -eq $Provider } | ForEach-Object {
        Write-Host "Removing old package $($_.Driver) ($($_.OriginalFileName | Split-Path -Leaf))"
        pnputil /delete-driver $_.Driver /uninstall /force | Out-Null
    }
    foreach ($store in "Root", "TrustedPublisher") {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_.Subject -eq $Subject } | ForEach-Object {
            Write-Host "Removing old certificate $($_.Thumbprint) from LocalMachine\$store"
            Remove-Item $_.PSPath
        }
    }
    if ($Uninstall) {
        pnputil /scan-devices | Out-Null
        Write-Host "Uninstalled."
        return
    }

    $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    $arch = if ([Environment]::Is64BitOperatingSystem) { "x64" } else { "x86" }
    $makecat = Get-ChildItem $kits -Recurse -Filter makecat.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq $arch } | Sort-Object FullName | Select-Object -Last 1
    $signtool = Get-ChildItem $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq $arch } | Sort-Object FullName | Select-Object -Last 1
    if (-not $makecat -or -not $signtool) {
        throw "makecat.exe / signtool.exe not found: install the Windows SDK (Signing Tools)."
    }

    $build = Join-Path $env:TEMP "pantech-usb-build"
    Remove-Item $build -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $build | Out-Null
    $infs = Get-ChildItem $PSScriptRoot -Filter *.inf
    $infs | Copy-Item -Destination $build

    $cdf = @(
        "[CatalogHeader]", "Name=pantech_usb.cat", "ResultDir=$build", "PublicVersion=0x0000001",
        "EncodingType=0x00010001", "CATATTR1=0x10010001:OSAttr:2:6.1,2:6.2,2:6.3,2:10.0", "",
        "[CatalogFiles]"
    ) + ($infs | ForEach-Object { "<hash>$($_.Name)=$(Join-Path $build $_.Name)" })
    $cdfPath = Join-Path $build "pantech_usb.cdf"
    Set-Content -Path $cdfPath -Value $cdf -Encoding ASCII
    & $makecat.FullName -v $cdfPath
    if ($LASTEXITCODE) { throw "makecat failed ($LASTEXITCODE)" }
    $cat = Join-Path $build "pantech_usb.cat"

    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
        -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable `
        -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(20)
    try {
        & $signtool.FullName sign /fd sha256 /sha1 $cert.Thumbprint /s My $cat
        if ($LASTEXITCODE) { throw "signtool failed ($LASTEXITCODE)" }
        $cer = Join-Path $build "signing.cer"
        Export-Certificate -Cert $cert -FilePath $cer | Out-Null
        foreach ($store in "Root", "TrustedPublisher") {
            Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            Write-Host "Trusted certificate $($cert.Thumbprint) in LocalMachine\$store"
        }
    } finally {
        Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
        Write-Host "Private key deleted."
    }

    foreach ($inf in $infs) {
        pnputil /add-driver (Join-Path $build $inf.Name) /install
        # 259: no matching device present yet, 3010: reboot suggested
        if ($LASTEXITCODE -and $LASTEXITCODE -notin 259, 3010) { throw "pnputil failed for $($inf.Name) ($LASTEXITCODE)" }
    }
    pnputil /scan-devices | Out-Null
    Write-Host "Done. Reconnect the phone if it does not show up."
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    $code = 1
} finally {
    Stop-Transcript | Out-Null
    if (-not $NoPause) { Read-Host "Press Enter to close" }
}
exit $code
