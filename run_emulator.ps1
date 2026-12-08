param(
    [int]$Instructions = 5000000,
    [int]$Seconds = 150,
    [ValidateRange(1, 2147483647)]
    [int]$TraceEvery = 1,
    [Nullable[int]]$I2cStatusWord = $null,
    [switch]$QdspControl,
    [ValidateRange(0, 1)]
    [Nullable[int]]$MdspClocksOff = $null,
    [Nullable[long]]$ClockResetCWord = $null,
    [switch]$QdspBootHandshake,
    [switch]$UsbController,
    [switch]$UsbInterruptMask,
    [ValidateRange(4, 252)]
    [Nullable[int]]$UsbCaplengthByte = $null,
    [ValidateRange(0, 65535)]
    [Nullable[int]]$UsbHciversionHalfword = $null,
    [Nullable[uint32]]$UsbHcsparamsWord = $null,
    [ValidateRange(0, 63)]
    [Nullable[int]]$UsbHwdeviceWord = $null,
    [ValidateRange(0, 31)]
    [Nullable[int]]$UsbPhyA68Bits = $null,
    [string[]]$UsbPhyReg = @(),
    [ValidateRange(0, 127)]
    [Nullable[int]]$UsbPhyFunctionControl = $null,
    [switch]$UsbControllerReset,
    [Nullable[uint32]]$UsbSecondaryCommandWord = $null,
    [Nullable[uint32]]$UsbOtgscWord = $null,
    [switch]$UsbModeRegister,
    [switch]$UsbPortscControls,
    [Nullable[uint32]]$UsbPortscStatus = $null,
    [string[]]$Usb2Cap = @(),
    [switch]$Usb2ControllerReset,
    [switch]$Usb2HostOperational,
    [Nullable[uint32]]$Usb2PortscStatus = $null,
    [string[]]$UsbAhbConfig = @(),
    [Nullable[int]]$UsbPhyInterfaceControl = $null,
    [switch]$UsbLpmCommandBits,
    [switch]$UimNoCard,
    [Nullable[int]]$UimStatusWord = $null,
    [Nullable[int]]$I2cTsc2007Result = $null,
    [Nullable[long]]$RfPdmControlWord = $null,
    [string[]]$Rtr6285Reg = $null,
    [Nullable[long]]$SleepctlStatus = $null,
    [switch]$MdspControl,
    [Nullable[int]]$MdspStartAck = $null,
    [switch]$MdspMailboxAck,
    [string]$NvDump = $null,
    [switch]$UsbPhyVendorWrites,
    [switch]$SdccController,
    [switch]$SdccNoCard,
    [switch]$TimerIrq,
    [string]$Out = "analysis/early-boot.json",
    [ValidateRange(0, 7)]
    [Nullable[int]]$GpioDriveReset = $null,
    [ValidateRange(0, 511)]
    [Nullable[int]]$ClockMiscReset = $null,
    [ValidateRange(0, 1441792)]
    [Nullable[int]]$ClockBootBits = $null,
    [ValidateRange(0, 15)]
    [Nullable[int]]$PllInitialMode = $null,
    [Nullable[uint32]]$MclkInitialWord = $null,
    [Nullable[uint32]]$MclkDividerBits = $null,
    [Nullable[uint32]]$AuxClock94Bits = $null,
    [Nullable[uint32]]$AuxClock90Bits = $null,
    [Nullable[uint32]]$ClockInversionWord = $null,
    [Nullable[uint32]]$CgcInitialWord = $null,
    [Nullable[uint32]]$AuxClock04Bits = $null,
    [Nullable[uint32]]$ClockA00Bit0 = $null,
    [Nullable[uint32]]$PicControlBits = $null,
    [Nullable[uint32]]$PicTriggerWord = $null,
    [Nullable[uint32]]$MaoIrqWord = $null,
    [Nullable[uint32]]$DmovClockBits = $null,
    [Nullable[uint32]]$DmovBusBits = $null,
    [Nullable[uint32]]$DmovDebugBit0 = $null,
    [Nullable[uint32]]$DmovStartStatusBits = $null,
    [Nullable[uint32]]$TimerWriteStatusBit0 = $null,
    [Nullable[uint32]]$HwMiscWord = $null,
    [Nullable[uint32]]$SsbiBusyBit0 = $null,
    [string[]]$PmicReg = @(),
    [string[]]$BbrxReg = @(),
    [Nullable[uint32]]$PmicFill = $null,
    [Nullable[uint32]]$AdieA04Bits = $null,
    [Nullable[uint32]]$ClockResetWord = $null,
    [string[]]$I2cControlWord = @(),
    [switch]$ProbeIdleIrq,
    [Nullable[uint32]]$ProbeIdleIrqSource = $null,
    [int]$ProbeIdleIrqCount = 1,
    [Nullable[uint32]]$ProbeIdleIrqSpacing = $null,
    [string[]]$CoReg = @(),
    [switch]$CoHostStatus,
    [string[]]$MaReg = @(),
    [Nullable[uint32]]$HwRevisionWord = $null,
    [string[]]$MddiReg = @(),
    [string[]]$MddiClientReg = @(),
    [string[]]$GpioInputBits = @(),
    [string[]]$MdpReg = @(),
    [string[]]$MdpDebugBus = @(),
    [Nullable[int]]$FlashTypeBit0 = $null,
    [switch]$NandController,
    [Nullable[uint32]]$NandSelectWord = $null,
    [string[]]$NandReg = @(),
    [switch]$NandErased,
    [switch]$NandMibibFromPdl,
    [switch]$NandPdlPayloads
)
$ErrorActionPreference = "Stop"
$probePython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $probePython)) {
    throw "Create .venv and install requirements-emulator.txt first. See docs/EMULATION_PROGRESS_RU.md."
}
Push-Location $PSScriptRoot
try {
    $driveArgs = @()
    if ($null -ne $GpioDriveReset) {
        $driveArgs = @("--gpio-drive-reset", "$GpioDriveReset")
    }
    $clockArgs = @()
    if ($null -ne $ClockMiscReset) {
        $clockArgs = @("--clock-misc-reset", "$ClockMiscReset")
    }
    if ($null -ne $ClockBootBits) {
        $clockArgs += @("--clock-boot-bits", "$ClockBootBits")
    }
    if ($null -ne $PllInitialMode) {
        $clockArgs += @("--pll-initial-mode", "$PllInitialMode")
    }
    if ($null -ne $MclkInitialWord) {
        $clockArgs += @("--mclk-initial-word", "$MclkInitialWord")
    }
    if ($null -ne $MclkDividerBits) {
        $clockArgs += @("--mclk-divider-bits", "$MclkDividerBits")
    }
    if ($null -ne $AuxClock94Bits) {
        $clockArgs += @("--aux-clock94-bits", "$AuxClock94Bits")
    }
    if ($null -ne $AuxClock90Bits) {
        $clockArgs += @("--aux-clock90-bits", "$AuxClock90Bits")
    }
    if ($null -ne $ClockInversionWord) {
        $clockArgs += @("--clock-inversion-word", "$ClockInversionWord")
    }
    if ($null -ne $CgcInitialWord) {
        $clockArgs += @("--cgc-initial-word", "$CgcInitialWord")
    }
    if ($null -ne $AuxClock04Bits) {
        $clockArgs += @("--aux-clock04-bits", "$AuxClock04Bits")
    }
    if ($null -ne $ClockA00Bit0) {
        $clockArgs += @("--clock-a00-bit0", "$ClockA00Bit0")
    }
    if ($null -ne $PicControlBits) {
        $clockArgs += @("--pic-control-bits", "$PicControlBits")
    }
    if ($null -ne $PicTriggerWord) {
        $clockArgs += @("--pic-trigger-word", "$PicTriggerWord")
    }
    if ($null -ne $MaoIrqWord) {
        $clockArgs += @("--mao-irq-word", "$MaoIrqWord")
    }
    if ($null -ne $DmovClockBits) {
        $clockArgs += @("--dmov-clock-bits", "$DmovClockBits")
    }
    if ($null -ne $DmovBusBits) {
        $clockArgs += @("--dmov-bus-bits", "$DmovBusBits")
    }
    if ($null -ne $DmovDebugBit0) {
        $clockArgs += @("--dmov-debug-bit0", "$DmovDebugBit0")
    }
    if ($null -ne $DmovStartStatusBits) {
        $clockArgs += @("--dmov-start-status-bits", "$DmovStartStatusBits")
    }
    if ($null -ne $TimerWriteStatusBit0) {
        $clockArgs += @("--timer-write-status-bit0", "$TimerWriteStatusBit0")
    }
    if ($null -ne $HwMiscWord) {
        $clockArgs += @("--hw-misc-word", "$HwMiscWord")
    }
    if ($null -ne $SsbiBusyBit0) {
        $clockArgs += @("--ssbi-busy-bit0", "$SsbiBusyBit0")
    }
    if ($null -ne $ClockResetWord) {
        $clockArgs += @("--clock-reset-word", "$ClockResetWord")
    }
    if ($null -ne $AdieA04Bits) {
        $clockArgs += @("--adie-a04-bits", "$AdieA04Bits")
    }
    if ($null -ne $PmicFill) {
        $clockArgs += @("--pmic-fill", "$PmicFill")
    }
    if ($ProbeIdleIrqCount -ne 1) {
        $clockArgs += @("--probe-idle-irq-count", "$ProbeIdleIrqCount")
    }
    if ($null -ne $ProbeIdleIrqSpacing) {
        $clockArgs += @("--probe-idle-irq-spacing", "$ProbeIdleIrqSpacing")
    }
    if ($null -ne $ProbeIdleIrqSource) {
        $clockArgs += @("--probe-idle-irq-source", "$ProbeIdleIrqSource")
    }
    if ($ProbeIdleIrq) {
        $clockArgs += "--probe-idle-irq"
    }
    $clockArgs += @("--trace-every", "$TraceEvery")
    if ($QdspBootHandshake) {
        $clockArgs += "--qdsp-boot-handshake"
    }
    if ($UsbController) {
        $clockArgs += "--usb-controller"
    }
    if ($UsbInterruptMask) {
        $clockArgs += "--usb-interrupt-mask"
    }
    if ($null -ne $UsbCaplengthByte) {
        $clockArgs += @("--usb-caplength-byte", "$UsbCaplengthByte")
    }
    if ($null -ne $UsbHciversionHalfword) {
        $clockArgs += @("--usb-hciversion-halfword", "$UsbHciversionHalfword")
    }
    if ($null -ne $UsbHwdeviceWord) {
        $clockArgs += @("--usb-hwdevice-word", "$UsbHwdeviceWord")
    }
    if ($null -ne $UsbHcsparamsWord) {
        $clockArgs += @("--usb-hcsparams-word", "$UsbHcsparamsWord")
    }
    if ($null -ne $UsbPhyA68Bits) {
        $clockArgs += @("--usb-phy-a68-bits", "$UsbPhyA68Bits")
    }
    foreach ($reg in $UsbPhyReg) {
        $clockArgs += @("--usb-phy-reg", "$reg")
    }
    if ($null -ne $UsbPhyFunctionControl) {
        $clockArgs += @("--usb-phy-function-control", "$UsbPhyFunctionControl")
    }
    if ($UsbControllerReset) {
        $clockArgs += "--usb-controller-reset"
    }
    if ($null -ne $UsbSecondaryCommandWord) {
        $clockArgs += @("--usb-secondary-command-word", "$UsbSecondaryCommandWord")
    }
    if ($null -ne $UsbOtgscWord) {
        $clockArgs += @("--usb-otgsc-word", "$UsbOtgscWord")
    }
    if ($UsbPhyVendorWrites) {
        $clockArgs += "--usb-phy-vendor-writes"
    }
    if ($UsbPortscControls) {
        $clockArgs += "--usb-portsc-controls"
    }
    if ($null -ne $SleepctlStatus) {
        $clockArgs += @("--sleepctl-status", "$SleepctlStatus")
    }
    foreach ($item in $Rtr6285Reg) {
        $clockArgs += @("--rtr6285-reg", "$item")
    }
    if ($null -ne $RfPdmControlWord) {
        $clockArgs += @("--rf-pdm-control-word", "$RfPdmControlWord")
    }
    if ($null -ne $I2cTsc2007Result) {
        $clockArgs += @("--i2c-tsc2007-result", "$I2cTsc2007Result")
    }
    if ($null -ne $UimStatusWord) {
        $clockArgs += @("--uim-status-word", "$UimStatusWord")
    }
    if ($UimNoCard) {
        $clockArgs += @("--uim-no-card")
    }
    if ($UsbLpmCommandBits) {
        $clockArgs += @("--usb-lpm-command-bits")
    }
    if ($null -ne $UsbPhyInterfaceControl) {
        $clockArgs += @("--usb-phy-interface-control", "$UsbPhyInterfaceControl")
    }
    foreach ($item in $UsbAhbConfig) {
        $clockArgs += @("--usb-ahb-config", $item)
    }
    if ($null -ne $Usb2PortscStatus) {
        $clockArgs += @("--usb2-portsc-status", "$Usb2PortscStatus")
    }
    if ($Usb2HostOperational) {
        $clockArgs += "--usb2-host-operational"
    }
    if ($Usb2ControllerReset) {
        $clockArgs += "--usb2-controller-reset"
    }
    foreach ($item in $Usb2Cap) {
        $clockArgs += @("--usb2-cap", $item)
    }
    if ($null -ne $UsbPortscStatus) {
        $clockArgs += @("--usb-portsc-status", "$UsbPortscStatus")
    }
    if ($UsbModeRegister) {
        $clockArgs += "--usb-mode-register"
    }
    if ($SdccController) {
        $clockArgs += "--sdcc-controller"
    }
    if ($SdccNoCard) {
        $clockArgs += "--sdcc-no-card"
    }
    if ($TimerIrq) {
        $clockArgs += "--timer-irq"
    }
    if ($null -ne $ClockResetCWord) {
        $clockArgs += @("--clock-reset-c-word", "$ClockResetCWord")
    }
    if ($null -ne $MdspClocksOff) {
        $clockArgs += @("--mdsp-clocks-off", "$MdspClocksOff")
    }
    if ($MdspControl) {
        # mDSP control word plus DSP banks 0x91000000..0x91BFFFFF as plain RAM (hypothesis).
        $clockArgs += @("--mdsp-control", "--ram", "0x91000000:0xC00000")
    }
    if ($NvDump) {
        $clockArgs += @("--nv-dump", $NvDump)
    }
    if ($MdspMailboxAck) {
        $clockArgs += @("--mdsp-mailbox-ack")
    }
    if ($null -ne $MdspStartAck) {
        $clockArgs += @("--mdsp-start-ack", "$MdspStartAck")
    }
    if ($QdspControl) {
        # Control-word log plus DSP memory 0x70000000..0x70BFFFFF as plain RAM (hypothesis).
        $clockArgs += @("--qdsp-control", "--ram", "0x70000000:0xC00000")
    }
    if ($null -ne $I2cStatusWord) {
        $clockArgs += @("--i2c-status-word", "$I2cStatusWord")
    }
    if ($NandPdlPayloads) {
        $clockArgs += "--nand-pdl-payloads"
    }
    if ($NandMibibFromPdl) {
        $clockArgs += "--nand-mibib-from-pdl"
    }
    if ($NandErased) {
        $clockArgs += "--nand-erased"
    }
    foreach ($reg in $NandReg) {
        $clockArgs += @("--nand-reg", "$reg")
    }
    if ($null -ne $NandSelectWord) {
        $clockArgs += @("--nand-select-word", "$NandSelectWord")
    }
    if ($NandController) {
        $clockArgs += "--nand-controller"
    }
    if ($null -ne $FlashTypeBit0) {
        $clockArgs += @("--flash-type-bit0", "$FlashTypeBit0")
    }
    foreach ($bus in $MdpDebugBus) {
        $clockArgs += @("--mdp-debug-bus", "$bus")
    }
    foreach ($reg in $MdpReg) {
        $clockArgs += @("--mdp-reg", "$reg")
    }
    foreach ($bits in $GpioInputBits) {
        $clockArgs += @("--gpio-input-bits", "$bits")
    }
    foreach ($reg in $MddiClientReg) {
        $clockArgs += @("--mddi-client-reg", "$reg")
    }
    foreach ($reg in $MddiReg) {
        $clockArgs += @("--mddi-reg", "$reg")
    }
    if ($null -ne $HwRevisionWord) {
        $clockArgs += @("--hw-revision-word", "$HwRevisionWord")
    }
    foreach ($reg in $CoReg) {
        $clockArgs += @("--co-reg", "$reg")
    }
    if ($CoHostStatus) {
        $clockArgs += @("--co-host-status")
    }
    foreach ($reg in $MaReg) {
        $clockArgs += @("--ma-reg", "$reg")
    }
    foreach ($reg in $I2cControlWord) {
        $clockArgs += @("--i2c-control-word", "$reg")
    }
    foreach ($reg in $BbrxReg) {
        $clockArgs += @("--bbrx-reg", "$reg")
    }
    foreach ($reg in $PmicReg) {
        $clockArgs += @("--pmic-reg", "$reg")
    }
    & $probePython -m emulator.run --instructions $Instructions --seconds $Seconds --ram 0x100000:0x100000 --bootinfo-ram --early-irq --timer-setup --exceptions --slow-counter --watchdog --diagnostics --boot-config --boot-pboot --boot-reset --gpio-setup @driveArgs @clockArgs --out $Out
    $probeExitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $probeExitCode
