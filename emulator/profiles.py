"""Named experiment profiles for probe().

Every value here is an explicit hypothesis documented in docs/*_RU.md and repeated in
report['assumptions'] at run time; a profile only bundles them for convenient reuse.
"""

# Latest full-boot profile (docs/WCDMA_L1_STMR_RU.md): Yamaha MA hypotheses, WCDMA STMR event words,
# VBATT ADC code; stops at ERROR_FATAL wl1m.c 5404 (mDSP WCDMA download timeout).

# Values firmware MaDevDrv_VerifyRegisters expects after the MA software reset.
MA_RESET_REGISTERS = {**{a: 0x60 for a in range(0xC0, 0xD0)}, **{a: 0x3C for a in range(0xD0, 0xE0)}}
# Hypothesis: per-channel registers MaSndDrv_ControlSequencer reads, all zero.
MA_SEQUENCER_CHANNEL_REGISTERS = {
    **{base + 6 * k: 0 for base in (0x05, 0x65, 0x115, 0x175, 0x1A9, 0x1AA) for k in range(16)},
    0x229: 0,
}

FULL_BOOT = dict(
    limit=400_000_000,
    seconds=3000,
    ram_regions=[(0x00100000, 0x00100000), (0x70000000, 0x00C00000), (0x91000000, 0x00C00000)],
    options=dict(
        early_irq=True, timer_setup=True, exceptions=True, slow_counter=True, bootinfo_ram=True,
        watchdog=True, diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
        gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF, clock_boot_bits=0,
        pll_initial_mode=0, mclk_initial_word=0, mclk_divider_bits=0, aux_clock94_bits=0,
        aux_clock90_bits=0, clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
        clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
        dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0, dmov_start_status_bits=0,
        timer_write_status_bit0=1, hw_misc_word=0, ssbi_busy_bit0=0,
        pmic_registers={0x02: 0x30}, pmic_fill=0, adie_a04_bits=0, bbrx_registers={0x01: 0},
        clock_reset_word=0, i2c_control_words={0x8: 0, 0xA: 0}, co_registers={7: 0x38, 0x64: 0xFF, 0x66: 0xFF, 0x80: 1, 0xB4: 0xFF, 0xB5: 0xFF},
        co_host_status=True, ma_registers=MA_RESET_REGISTERS, adie_adc_codes={1: 0x9B},
        hw_revision_word=0x101C00E1,
        mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0}, mddi_client_registers={0xBB: 0},
        gpio_input_bits={5: 0, 2: 0, 3: 0x400, 0: 0x4}, mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0},
        mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1,
        nand_controller=True, nand_select_word=2,
        nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC},
        nand_mibib_from_pdl=True, nand_pdl_payloads=True,
        i2c_status_word=0, qdsp_control=True, mdsp_clocks_off=1, clock_reset_c_word=0,
        timer_irq=True, trace_every=1024, sdcc_controller=True, sdcc_no_card=True,
        qdsp_boot_handshake=True,
        usb_controller=True, usb_phy_a68_bits=0, usb_phy_registers={0x15: 0, 0x31: 0, 0x14: 0, 0x30: 0},
        usb_phy_function_control=0x41, usb_controller_reset=True, usb_secondary_command_word=0,
        usb_otgsc_word=0x1120, usb_mode_register=True, usb_portsc_controls=True,
        usb_portsc_status=0, usb_phy_vendor_writes=True, usb_interrupt_mask=True,
        usb_caplength_byte=0x40, usb_hciversion_halfword=0x0100, usb_hcsparams_word=0x00010011,
        usb_hwdevice_word=0x21, usb_ahb_config={0x90: 0, 0x98: 0, 0x9C: 0},
        usb_phy_interface_control=0, usb_lpm_command_bits=True,
        uim_no_card=True, uim_status_word=0x0C, i2c_tsc2007_result=0,
        rf_pdm_control_word=0, rtr6285_registers={0x0E: 0x10, 0xE7: 0},
        sleepctl_status=1, mdsp_control=True, mdsp_start_ack=1, mdsp_mailbox_ack=True,
        usb2_capability={0x100: 0x40, 0x102: 0x0100, 0x104: 0x00010011, 0x108: 0x6},
        usb2_controller_reset=True, usb2_host_operational=True, usb2_portsc_status=0,
    ),
)

# Experimental route documented in docs/UI_FASTPATH_RU.md. The viewer previews
# the guest's MDP source image; this does not implement MDP DMA or panel output.
UI_FASTPATH = dict(
    limit=345_000_000, seconds=5000, ram_regions=list(FULL_BOOT['ram_regions']),
    display_source='mdp-source',
    options={**FULL_BOOT['options'],
        'mdsp_module_ack': True, 'mdsp_gsm_ready': 1, 'mdsp_wcdma_ready': 1,
        'gstmr_running': True, 'wcdma_stmr_running': True, 'wcdma_dl_latches': 0,
        'pic_raw_status': True, 'rf_lna_writes': True, 'rf_rxfe_latches': 0,
        'sbi_hw_request': True, 'rtr6285_registers': {0x0E: 16, 0xE7: 0, 0x51: 128},
        'adie_registers': {0: 0}, 'gstmr_frame_irq': 19361, 'mdsp_sync_done': True,
        'wcdma_stmr_events': True,
        # 0x220AFB4 MMS_InitDefaultContents: first-boot content copy in the UI task on the first tap.
        # 0x18B5FF0 sleep_ok_for_hw_tcxo_shutdown: no TCXO-shutdown sleep (MAO sleep counter and
        # wake-up timer are not modeled); the idle phone stays in the light sleep loop.
        # 0xF49546 PAL_key_SetKeyHold: no touch auto-hold after the backlight timeout (the hold key
        # that releases it is not modeled); a tap still wakes the screen.
        'function_returns': {0x593664: 0, 0x885D88: 0, 0x1B4BD8A: 0, 0x220AFB4: 0, 0x18B5FF0: 0,
                             0xF49546: 0},
        # SAPP applet copy loop (code in RAM, loaded on the first tap): skipped only while the code
        # at that address matches (docs/UI_FASTPATH_RU.md).
        'function_returns_guarded': {0x7D49F16: (0, 'f0b501252b1c5920000187b050a25449')},
        'nv_dump': 'nv_dump.json',
        'gpio_input_bits': {5: 0, 2: 0, 3: 0x400, 0: 4, 6: 3, 4: 1 << 25},
        # ch8: earphone remote-key ladder (sys_hs_SenseRemoteKey, table 0x03272A78): >= 0xED = no key.
        'adie_adc_codes': {1: 0x9B, 8: 0xFF, 9: 0xFF, 15: 0x30},
        'mdp_script_done': True, 'mddi_irq_any_boundary': True, 'mddi_list_delay': 5000,
        # Register-only MDDI lists finish in 200 instructions: disp_off masks INTEN 757 instructions
        # after its last list, and a 5000-instruction completion was never serviced (HS hung).
        'mddi_short_list_delay': 200,
        # mdp_modify_vsync_script reads the scan-line counter +0x14 (docs/UI_FASTPATH_RU.md).
        'mdp_registers': {**FULL_BOOT['options']['mdp_registers'], 0x14: 0},
        # Yamaha MA: power-ready status, idle DSP, intermediate and sequencer
        # channel registers read by the key-click sound (docs/UI_FASTPATH_RU.md).
        'ma_power_ready': True,
        'co_registers': {**FULL_BOOT['options']['co_registers'], 0x3F: 0, 0x3C: 0},
        'ma_intermediate_registers': {0x38: 0, 0x11: 0, 0x20: 0, 0x21: 0, 0x22: 0},
        'ma_registers': {**MA_SEQUENCER_CHANNEL_REGISTERS, **MA_RESET_REGISTERS},
        # MA interrupt (FIFO drain, end-of-sequence SoftInt3): without it a sound never ends and
        # sound_SetMedia polls forever after the menu tap.
        'ma_irq': 200_000,
        # GSM frame period 4.615 ms on the counter_scale time base (19361 at 128 instructions per
        # tick, x32 at 4096); before counter_scale it was 193610, ten times rarer than real.
        'gstmr_frame_irq': 619_552,
        # Guest CPU about 134 MIPS against the 32 kHz slow counter (128 = 4 MIPS): UI work fits
        # inside the backlight and touch auto-hold timeouts (docs/UI_FASTPATH_RU.md).
        'counter_scale': 4096,
        # Idle costs nothing: on the halt pulse and in the sleep task's no-sleep loop exit
        # (sleep_process_kick_sig 0x18B61EE) the clock jumps to the next modeled event.
        'halt_skip': 50_000_000, 'idle_skip_pcs': (0x18B61EE,),
    },
)

PROFILES = {'full-boot': FULL_BOOT, 'ui-fastpath': UI_FASTPATH}
