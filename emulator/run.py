"""Bounded physical-entry probe, NOT a working phone/bootloader model.

python -m emulator.run --out analysis/first-run.json
"""
import argparse
import inspect
from collections import deque, Counter
from dataclasses import asdict
import json
from pathlib import Path
import time
import os
import struct
from functools import lru_cache

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import (Uc, UcError, UC_ERR_INSN_INVALID, UC_ARCH_ARM, UC_MODE_ARM,
                     UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR)
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_PC,
                               UC_ARM_REG_CPSR, UC_ARM_REG_R0, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR)
from .firmware import Firmware
from .diagnostics import (MEMFILL_ENTRY, memory_fill_snapshot, QDSP_READY_POLL,
                          qdsp_ready_snapshot, USB_TRACE_SITES, usb_context_snapshot)
from .nand import reconstruct_mibib, load_pdl_payloads
from .devices import (ReadOnlyWord, RXFELatches, WCDMA_DL_WINDOWS, SBIHwRequestEnable, USBSecondaryCommand, USBStartupControl, SDCCController, QDSPControl, MDSPControl, NANDController, ExternalCoPorts, UIMInitializationRegisters, I2CControllerRegisters, PMICRegisters, BbrxRegisters, RTR6285Registers, EarlyInterruptRegisters, SlowCounter, SecondaryGPIORegisters, SecondaryPICRegisters,
                      AuxiliaryClockInit, pic_source_location, ClockGateInit, ClockCGCRegisters, DMOVBusControl, MemoryRefreshRegisters, UnsupportedRegister)
from .armv5 import enter_exception, enter_irq, effective_address, is_permanently_undefined
from .bootinfo import BootInfo
from .bootstrap import prepare_shared_configuration, S0189128_SHA
from .display import DisplayTrace
from .led_matrix import LEDMatrix
from .nv_override import NVDumpOverride, READ_ITEM as NV_READ_ITEM, WRITE_ITEM as NV_WRITE_ITEM
from . import snapshot as snapshots

TIMER_IRQ_SOURCE = 27  # timer_task logical 34 -> L1 table 0x030CDDA0 entry 27
# Touch: tsc_install_pen_isr registers GPIO 0x41 (bank 3 bit 10 of table 0x02C9A5C4); HAL
# gpioint group 3 (status +0x5E8) belongs to group id 1 -> tramp 0x3D -> HAL 0x3A -> vector 43.
TSC_ADDRESS, TOUCH_PEN_BIT, TOUCH_GPIO_STATUS, GPIO_GROUP1_VECTOR = 0x48, 0x400, 0x5E8, 43
TOUCH_TRIGGER_EDGE, TOUCH_TRIGGER_POLARITY = 0x5D4, 0x5C0  # group 3 descriptor +0x1C, +0x20
# Side-key matrix (sys_hs_SenseMatrixKey 0x008D8B64): code -> (bank 6 row bit, bank 2 column bit).
# Rows are GPIO 62/63 (sys_hs_install_keypress_isr), interrupt bits 0x80/0x100 of group 3.
KEY_MATRIX = {0x1E: (0x1, 0x400), 0x1C: (0x1, 0x800), 0x1D: (0x2, 0x800)}
KEY_ROW_IRQ_BITS = {0x1: 0x80, 0x2: 0x100}
# machdep_IntHandler is registered for GPIO 0x26 (38): primary gpioint group 1, bit 6, status
# 0x800005E0. tramp_gpio_init hooks tramp 0x3C (block 0) -> HAL 0x39; vector 42 follows the
# touch pair tramp 0x3D -> HAL 0x3A -> vector 43 (hypothesis, not read from a table).
MA_GPIO_STATUS, MA_GPIO_BIT, MA_GPIO_VECTOR = 0x5E0, 0x40, 42
# pm_init_delayed: gpio_int_set_handler(40, pm_isr). HAL_gpioint descriptor table 0x030CDC44
# (10 words: block, first, last, -, enable, status, clear, type, polarity, mask): GPIOs 39-54 =
# secondary group 2, status 0x5E4, type 0x5D0, polarity 0x5BC -> GPIO 40 = bit 0x2, vector 43.
PMIC_GPIO_STATUS, PMIC_GPIO_BIT, PMIC_TRIGGER_EDGE, PMIC_TRIGGER_POLARITY = 0x5E4, 0x2, 0x5D0, 0x5BC
# Camera cover (hold) switch: sys_hs_SenseNormalSlide reads bank 2 IN (0x84004440) bit 0x4 = GPIO 41;
# sys_hs_install_device_isr arms GPIO 41 for the opposite level. Same group 2 as GPIO 40.
COVER_GPIO_BIT = 0x4
DIAGNOSTIC_SITES = {0x024D01E4: 'AMSS message formatter (inferred)',
                    0x02DE71BC: 'AMSS terminal routine (inferred)'}


# probe options that do not change guest behaviour; a snapshot may be resumed with other values.
SNAPSHOT_TOOLING_OPTIONS = frozenset({
    'limit', 'seconds', 'observer', 'observer_every', 'watch_pcs', 'stop_at_pcs', 'event_log',
    'progress_every', 'snapshot_at', 'snapshot_path', 'resume_from', 'resume_option_changes', 'fast',
    'snapshot_requests', 'fast_batch', 'realtime', 'nand_copy_shortcut'})
def add_direct_block_hook(uc, callback):
    """UC_HOOK_BLOCK without the binding's two wrapper layers (fast mode calls it per block).

    Same contract as Uc.hook_add: an exception is kept on the engine and stops emulation."""
    import ctypes
    from unicorn.unicorn_py3.unicorn import HOOK_CODE_CFUNC, uclib, uc_hook_h

    def raw(handle, address, size, key):
        try:
            callback(uc, address, size, None)
        except BaseException as error:
            if uc._hook_exception is None:
                uc._hook_exception = error
            uc.emu_stop()

    pointer = HOOK_CODE_CFUNC(raw)
    handle = uc_hook_h()
    status = uclib.uc_hook_add(uc._uch, ctypes.byref(handle), UC_HOOK_BLOCK, pointer,
                               ctypes.c_void_p(0), ctypes.c_uint64(1), ctypes.c_uint64(0))
    if status:
        raise UcError(status)
    uc._callbacks[handle.value] = pointer  # keep the callback alive with the engine


# __rt_memcpy veneer the NAND driver calls to copy a sector out of the controller buffer
# (flash_nand_ctlr_a_read_page: 512 data bytes, then 16 spare bytes from 0xF9C00000/0xF9C00200).
NAND_MEMCPY_VENEER = 0x220710
NAND_BUFFER_VIRTUAL = 0xF9C00000

# Fast mode: guest instructions per batch between device/IRQ checks.
FAST_BATCH = 10_000
# Fast mode: device/timer/IRQ checks at least this often (one 32 kHz tick in the time base).
FAST_SERVICE = 128
# Probe locals that belong to the current run, never to a snapshot.
SNAPSHOT_RUN_LOCALS = SNAPSHOT_TOOLING_OPTIONS | {
    'started', 'watch_hits', 'live_file', 'progress_next', 'observer_next', 'firmware',
    'snapshot_state', 'snapshot_fingerprint', 'mmio_ranges', 'mmio_callbacks'}


def attach_led_matrix(irq):
    """Feed bus-6 transactions (I2CTrace on GPIO bank 5) into the passive dot-LED model."""
    trace = getattr(irq, 'led_i2c_trace', None) if irq else None
    if trace is None:
        return None
    matrix = irq.__dict__.get('led_matrix')
    if matrix is None:
        matrix = irq.__dict__['led_matrix'] = LEDMatrix()
    trace.__dict__['sink'] = matrix.transaction
    return matrix


def drag_points(touch_press):
    """Raw points a drag passes through: 'path' (a polyline), else (x, y) -> (x2, y2)."""
    if 'path' in touch_press:
        return [tuple(point) for point in touch_press['path']]
    return [(touch_press['x'], touch_press['y']), (touch_press['x2'], touch_press['y2'])]


def drag_position(touch_press, now):
    """Raw (x, y) of a drag from 'at' to 'release', equal time per segment of drag_points."""
    points = drag_points(touch_press)
    span = touch_press['release'] - touch_press['at']
    t = min(max(now - touch_press['at'], 0), span) / span * (len(points) - 1)
    segment = min(int(t), len(points) - 2)
    (x0, y0), (x1, y1), f = points[segment], points[segment + 1], t - segment
    return round(x0 + (x1 - x0) * f), round(y0 + (y1 - y0) * f)


def probe(firmware, limit=20000, seconds=5, ram_regions=(), early_irq=False, timer_setup=False, exceptions=False, slow_counter=False, bootinfo_ram=False, watchdog=False, diagnostics=False, boot_config=False, boot_pboot=False, boot_reset=False, gpio_setup=False, gpio_drive_reset=None, clock_misc_reset=None, clock_boot_bits=None, pll_initial_mode=None, mclk_initial_word=None, mclk_divider_bits=None, aux_clock94_bits=None, aux_clock90_bits=None, clock_inversion_word=None, cgc_initial_word=None, aux_clock04_bits=None, clock_a00_bit0=None, pic_control_bits=None, pic_trigger_word=None, mao_irq_word=None, dmov_clock_bits=None, dmov_bus_bits=None, dmov_debug_bit0=None, dmov_start_status_bits=None, timer_write_status_bit0=None, hw_misc_word=None, ssbi_busy_bit0=None, pmic_registers=None, pmic_fill=None, adie_a04_bits=None, bbrx_registers=None, clock_reset_word=None, i2c_control_words=None, probe_idle_irq=False, probe_idle_irq_source=None, probe_idle_irq_count=1, probe_idle_irq_spacing=None, co_registers=None, hw_revision_word=None, mddi_registers=None, mddi_client_registers=None, gpio_input_bits=None, mdp_registers=None, mdp_debug_bus=None, flash_type_bit0=None, nand_controller=False, nand_select_word=None, nand_registers=None, nand_erased=False, nand_mibib_from_pdl=False, nand_pdl_payloads=False, trace_every=1, i2c_status_word=None, qdsp_control=False, mdsp_clocks_off=None, clock_reset_c_word=None, timer_irq=False, sdcc_controller=False, qdsp_boot_handshake=False, usb_controller=False, usb_phy_a68_bits=None, usb_phy_registers=None, usb_phy_function_control=None, usb_controller_reset=False, usb_secondary_command_word=None, usb_otgsc_word=None, usb_mode_register=False, usb_portsc_controls=False, usb_phy_vendor_writes=False, usb_interrupt_mask=False, usb_caplength_byte=None, usb_hciversion_halfword=None, usb_hcsparams_word=None, sdcc_no_card=False, usb_hwdevice_word=None, usb_portsc_status=None, usb2_capability=None, usb2_controller_reset=False, usb2_host_operational=False, usb2_portsc_status=None, usb_ahb_config=None, usb_phy_interface_control=None, usb_lpm_command_bits=False, uim_no_card=False, uim_status_word=None, i2c_tsc2007_result=None, rf_pdm_control_word=None, rtr6285_registers=None, sleepctl_status=None, mdsp_control=False, mdsp_start_ack=None, mdsp_mailbox_ack=False, nv_dump=None, co_host_status=False, ma_registers=None, adie_adc_codes=None, mdsp_module_ack=False, mdsp_gsm_ready=None, gstmr_count_word=None, pic_raw_status=False, rf_lna_writes=False, rf_rxfe_latches=None, sbi_hw_request=False, adie_registers=None, gstmr_frame_irq=None, mdsp_wcdma_ready=None, gstmr_running=False, wcdma_stmr_running=False, wcdma_dl_latches=None, mdsp_sync_done=False, wcdma_stmr_events=False, mdsp_sync_status_ok=False, mdsp_search_done=None, rf_tx_status=None, function_returns=None, mdp_script_done=False, mddi_irq_any_boundary=False, mddi_list_delay=None, touch_press=None, ma_power_ready=False, ma_intermediate_registers=None, observer=None, observer_every=1_000_000, watch_pcs=None, stop_at_pcs=None, event_log=None, progress_every=None, snapshot_at=None, snapshot_path=None, resume_from=None, resume_option_changes=(), fast=False, function_returns_guarded=None, ma_irq=None, mddi_short_list_delay=None, counter_scale=None, halt_skip=None, idle_skip_pcs=None, snapshot_requests=None, key_press=None, power_key_press=None, cover_switch=None, fast_batch=None, realtime=False, nand_copy_shortcut=False):
    # Snapshot fingerprint: every option that shapes the guest, not the tooling around the run.
    snapshot_fingerprint = {key: snapshots.canonical(firmware.sha256 if key == 'firmware' else value)
                            for key, value in locals().items() if key not in SNAPSHOT_TOOLING_OPTIONS}
    if (snapshot_at is None) != (snapshot_path is None):
        raise ValueError('snapshot_at and snapshot_path go together')
    if usb_ahb_config and not usb_controller:
        raise ValueError('USB AHB config requires --usb-controller')
    if usb2_controller_reset and usb_secondary_command_word is None:
        raise ValueError('Second-core reset acknowledgement requires --usb-secondary-command-word')
    if usb2_capability and usb_secondary_command_word is None:
        raise ValueError('Second-core capability seeds require --usb-secondary-command-word')
    if usb_portsc_status is not None and not usb_portsc_controls:
        raise ValueError('USB PORTSC status requires --usb-portsc-controls')
    if usb_hwdevice_word is not None and not usb_controller:
        raise ValueError('USB HWDEVICE requires --usb-controller')
    if sdcc_no_card and not sdcc_controller:
        raise ValueError('SDCC no-card model requires --sdcc-controller')
    if usb_hcsparams_word is not None and not usb_controller:
        raise ValueError("USB HCSPARAMS requires --usb-controller")
    if usb_hciversion_halfword is not None and not usb_controller:
        raise ValueError("USB HCIVERSION requires --usb-controller")
    if usb_caplength_byte is not None and not usb_controller:
        raise ValueError("USB CAPLENGTH requires --usb-controller")
    if usb_interrupt_mask and not usb_controller:
        raise ValueError("USBINTR model requires --usb-controller")
    if usb_phy_vendor_writes and not usb_controller:
        raise ValueError('PHY vendor writes require the verified USB controller adapter')
    if usb_portsc_controls and not usb_controller:
        raise ValueError('PORTSC control model requires the verified USB controller adapter')
    if usb_mode_register and not usb_controller:
        raise ValueError('USBMODE model requires the verified USB controller adapter')
    if usb_otgsc_word is not None and not usb_controller:
        raise ValueError("USB OTGSC seed requires --usb-controller")
    if usb_secondary_command_word is not None and (not usb_controller or firmware.sha256 != S0189128_SHA):
        raise ValueError("Secondary USB command word requires USB controller and verified S0189128")
    if usb_controller_reset and not usb_controller:
        raise ValueError("USB controller reset requires --usb-controller")
    if usb_phy_function_control is not None and not usb_controller:
        raise ValueError("ULPI Function Control requires --usb-controller")
    if usb_phy_registers is not None and not usb_controller:
        raise ValueError("USB PHY registers require --usb-controller")
    if usb_phy_a68_bits is not None and (not usb_controller or not early_irq):
        raise ValueError("USB PHY A68 bits require --usb-controller and --early-irq")
    if usb_controller and firmware.sha256 != S0189128_SHA:
        raise ValueError("USB startup requires verified S0189128")
    if qdsp_boot_handshake and (not qdsp_control or firmware.sha256 != S0189128_SHA):
        raise ValueError('QDSP boot handshake requires --qdsp-control and verified S0189128')
    if not isinstance(trace_every, int) or trace_every < 1:
        raise ValueError('trace_every must be a positive integer')
    if i2c_status_word is not None and not early_irq:
        raise ValueError('I2C status hypothesis requires --early-irq')
    if mddi_registers is not None and not early_irq:
        raise ValueError('MDDI host hypotheses require --early-irq')
    if hw_revision_word is not None and not early_irq:
        raise ValueError('Hardware revision word hypothesis requires --early-irq')
    if co_registers is not None and not early_irq:
        raise ValueError('External Co register hypotheses require --early-irq')
    if not isinstance(probe_idle_irq_count, int) or not 1 <= probe_idle_irq_count <= 64 or (probe_idle_irq_count != 1 and (not probe_idle_irq or probe_idle_irq_source is None or not isinstance(probe_idle_irq_spacing, int) or probe_idle_irq_spacing <= 0)):
        raise ValueError('Repeated idle IRQ probe requires source, count 1..64 and positive explicit instruction spacing')
    if probe_idle_irq_spacing is not None and (probe_idle_irq_count == 1 or probe_idle_irq_spacing <= 0):
        raise ValueError('Idle IRQ spacing is only valid for a repeated probe')
    if probe_idle_irq_source is not None and (not probe_idle_irq or not 0 <= probe_idle_irq_source <= 50):
        raise ValueError('Explicit idle PIC source requires --probe-idle-irq and source 0..50')
    if probe_idle_irq and (not exceptions or not early_irq or firmware.sha256 != S0189128_SHA):
        raise ValueError('Idle IRQ probe requires --exceptions, --early-irq and verified S0189128')
    if limit <= 0 or seconds <= 0:
        raise ValueError("Execution budgets must be positive")
    if (boot_pboot or boot_reset) and not boot_config:
        raise ValueError('Additional boot segments require shared boot configuration preparation')
    if gpio_drive_reset is not None and (not gpio_setup or not 0 <= gpio_drive_reset <= 7):
        raise ValueError('GPIO drive reset requires --gpio-setup and a code 0..7')
    if clock_misc_reset is not None and (not early_irq or not 0 <= clock_misc_reset <= 0x1FF):
        raise ValueError('Misc clock hypothesis requires --early-irq and a nine-bit value')
    if clock_boot_bits is not None and (not early_irq or clock_boot_bits < 0 or clock_boot_bits & ~0x00160000):
        raise ValueError('Clock boot hypothesis requires --early-irq and bits within 0x00160000')
    if pll_initial_mode is not None and (not early_irq or not 0 <= pll_initial_mode <= 15):
        raise ValueError('PLL mode hypothesis requires --early-irq and a four-bit mode')
    if mclk_initial_word is not None and (not early_irq or not 0 <= mclk_initial_word <= 0xFFFFFFFF):
        raise ValueError('MCLK hypothesis requires --early-irq and a 32-bit word')
    if mclk_divider_bits is not None and (not early_irq or mclk_divider_bits < 0 or mclk_divider_bits & ~0x3FFFFFC0):
        raise ValueError('MCLK divider hypothesis requires --early-irq and bits within 0x3FFFFFC0')
    if aux_clock94_bits is not None and (clock_boot_bits is None or aux_clock94_bits < 0 or aux_clock94_bits & ~0x3FF3FFFF):
        raise ValueError('Aux clock 0x94 hypothesis requires --clock-boot-bits and bits within 0x3FF3FFFF')
    if aux_clock90_bits is not None and (clock_boot_bits is None or aux_clock90_bits < 0 or aux_clock90_bits & ~0x0018FFFF):
        raise ValueError('Aux clock 0x90 hypothesis requires --clock-boot-bits and bits within 0x0018FFFF')
    if clock_inversion_word is not None and (not early_irq or not 0 <= clock_inversion_word <= 0xFFFFFFFF):
        raise ValueError('Clock inversion hypothesis requires --early-irq and a 32-bit word')
    if aux_clock04_bits is not None and (clock_boot_bits is None or not 0 <= aux_clock04_bits <= 3):
        raise ValueError('Aux clock 0x04 hypothesis requires --clock-boot-bits and bits within 0x3')
    if i2c_control_words is not None and not early_irq:
        raise ValueError('I2C control hypotheses require --early-irq')
    if clock_reset_word is not None and (not early_irq or not 0 <= clock_reset_word <= 0xFFFFFFFF):
        raise ValueError('Clock reset word requires --early-irq and a 32-bit value')
    if adie_a04_bits is not None and (not early_irq or adie_a04_bits < 0 or adie_a04_bits & ~0x3EFBF):
        raise ValueError('ADIE 0xA04 hypothesis requires --early-irq and bits within 0x3EFBF')
    if clock_a00_bit0 is not None and (clock_boot_bits is None or not early_irq or clock_a00_bit0 not in (0, 1)):
        raise ValueError('Clock status 0xA00 hypothesis requires --early-irq, --clock-boot-bits and bit value 0 or 1')
    if cgc_initial_word is not None and (clock_boot_bits is None or not 0 <= cgc_initial_word <= 0xFFFFFFFF):
        raise ValueError("CGC hypothesis requires --clock-boot-bits and a 32-bit word")
    if pic_control_bits is not None and (not early_irq or pic_control_bits < 0 or pic_control_bits & ~6):
        raise ValueError("PIC control hypothesis requires --early-irq and bits within 0x6")
    if pic_trigger_word is not None and (not early_irq or not 0 <= pic_trigger_word <= 0xFFFFFFFF):
        raise ValueError("PIC trigger hypothesis requires --early-irq and a 32-bit word")
    if mao_irq_word is not None and (not slow_counter or not 0 <= mao_irq_word <= 0xFFFFFFFF):
        raise ValueError("MAO IRQ hypothesis requires --slow-counter and a 32-bit word")
    if dmov_clock_bits is not None and (clock_boot_bits is None or dmov_clock_bits < 0 or dmov_clock_bits & ~0x3FC):
        raise ValueError("DMOV clock hypothesis requires --clock-boot-bits and bits within 0x3FC")
    if dmov_bus_bits is not None and (dmov_clock_bits is None or dmov_bus_bits < 0 or dmov_bus_bits & ~0xFFFFFC00):
        raise ValueError("DMOV bus hypothesis requires --dmov-clock-bits and bits within 0xFFFFFC00")
    if dmov_debug_bit0 is not None and (dmov_bus_bits is None or dmov_debug_bit0 not in (0, 1)):
        raise ValueError("DMOV debug hypothesis requires --dmov-bus-bits and a single bit")
    if dmov_start_status_bits is not None and (dmov_debug_bit0 is None or dmov_start_status_bits < 0 or dmov_start_status_bits & ~0xF8000000):
        raise ValueError("DMOV start status hypothesis requires --dmov-debug-bit0 and bits within 0xF8000000")
    if timer_write_status_bit0 is not None and (not slow_counter or timer_write_status_bit0 not in (0, 1)):
        raise ValueError("Timer write status requires --slow-counter and a single bit")
    if pmic_fill is not None and pmic_registers is None:
        pmic_registers = {}
    if rtr6285_registers is not None and (ssbi_busy_bit0 is None or clock_boot_bits is None):
        raise ValueError('--rtr6285-reg requires --ssbi-busy-bit0 and the auxiliary clock model')
    if bbrx_registers is not None and (ssbi_busy_bit0 is None or clock_boot_bits is None):
        raise ValueError('BBRX register hypotheses require --ssbi-busy-bit0 and --clock-boot-bits')
    if pmic_registers is not None and ssbi_busy_bit0 is None:
        raise ValueError('PMIC register hypotheses require --ssbi-busy-bit0')
    if ssbi_busy_bit0 is not None and (not slow_counter or clock_boot_bits is None or ssbi_busy_bit0 not in (0, 1)):
        raise ValueError('SSBI busy hypothesis requires --slow-counter, --clock-boot-bits and a single bit')
    if hw_misc_word is not None and (clock_boot_bits is None or not 0 <= hw_misc_word <= 0xFFFFFFFF):
        raise ValueError('hw_misc hypothesis requires --clock-boot-bits and a 32-bit word')
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM_926)
    mmio_ranges = []  # snapshots skip these: reading them would call the device models
    mmio_callbacks = []  # their closures hold device models that no other hook reaches
    backend_mmio_map = uc.mmio_map

    def tracked_mmio_map(address, size, *callbacks):
        mmio_ranges.append((address, size))
        mmio_callbacks.extend(callback for callback in callbacks if callable(callback))
        return backend_mmio_map(address, size, *callbacks)
    uc.mmio_map = tracked_mmio_map
    bootinfo = BootInfo(firmware) if bootinfo_ram else None
    # Map only ELF-described physical memory, rounded to backend page boundaries.
    pages = set()
    for s in firmware.segments:
        pages.update(range(s.physical & ~4095, (s.physical+s.memory_size+4095) & ~4095, 4096))
    extra_regions = list(ram_regions) + (bootinfo.ram_regions() if bootinfo else [])
    for start, size in extra_regions:
        if start % 4096 or size <= 0 or size % 4096 or start < 0 or start+size > 2**32:
            raise ValueError('RAM must be positive, page aligned, within ARM32')
        pages.update(range(start, start+size, 4096))
    ordered = sorted(pages)
    if ordered:
        start = previous = ordered[0]
        for page in ordered[1:]:
            if page != previous + 4096:
                uc.mem_map(start, previous + 4096 - start)
                start = page
            previous = page
        uc.mem_map(start, previous + 4096 - start)
    for s in firmware.segments:
        if s.file_size:
            uc.mem_write(s.physical, firmware.payload(s))
    # Backend mappings are RWX for observation; ELF permissions are not enforced.
    for s in firmware.segments:
        if bytes(uc.mem_read(s.physical, s.file_size)) != firmware.payload(s):
            raise ValueError("Overlapping ELF payloads disagree")
    report = dict(firmware_sha256=firmware.sha256, firmware=str(firmware.path),
                  backend="Unicorn ARM926", entry_virtual=firmware.entry_virtual,
                  entry_physical=firmware.entry_physical,
                  assumptions=["ELF physical entry, not hardware reset",
                               "Zero initial RAM and registers; CPSR=SVC, IRQ/FIQ masked",
                               "No boot ROM or manually mapped virtual aliases",
                               "ELF physical regions mapped RWX; no permission fidelity"],
                  segments=[asdict(s) for s in firmware.segments],
                  payload_verified=True, instructions=0, system_instructions=[],
                  additional_ram_hypotheses=list(ram_regions),
                  stop="instruction_budget", unmapped=None)
    report['mmio'] = []
    report['pic_trace'] = dict(events=[], dropped=0)
    if boot_config:
        report['boot_configuration'] = prepare_shared_configuration(uc, firmware, progressive=boot_pboot, reset=boot_reset)
    report['guest_diagnostics'] = []
    display_trace = DisplayTrace(firmware) if diagnostics else None
    if diagnostics and firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
        raise ValueError('Diagnostic hook addresses require the verified S0189128 image')
    if bootinfo:
        report['bootinfo'] = bootinfo.summary()
    report['exceptions'] = []
    exception_counts = Counter()
    exception_tail = deque(maxlen=32)
    svc_tail = deque(maxlen=32)
    report['executed_entries'] = []
    entries = {s.virtual for s in firmware.segments if s.file_size}
    seen_entries = set()
    component_names = {item['entry']: item['name'] for item in bootinfo.components} if bootinfo else {}
    report['assumptions'].append('Exception delivery: SVC and proven translation/domain faults only' if exceptions else 'CPU exceptions stop execution')
    if timer_setup and not early_irq:
        raise ValueError('Timer setup requires the early register window')
    if gpio_setup and not early_irq:
        raise ValueError('GPIO setup requires the early register window')
    irq = EarlyInterruptRegisters(timer_setup=timer_setup, gpio_setup=gpio_setup, gpio_drive_reset=gpio_drive_reset, clock_misc_reset=clock_misc_reset, clock_boot_bits=clock_boot_bits, pll_initial_mode=pll_initial_mode, mclk_initial_word=mclk_initial_word, mclk_divider_bits=mclk_divider_bits, clock_inversion_word=clock_inversion_word, clock_a00_bit0=clock_a00_bit0, pic_control_bits=pic_control_bits, pic_trigger_word=pic_trigger_word, adie_a04_bits=adie_a04_bits, clock_reset_word=clock_reset_word, hw_revision_word=hw_revision_word, mddi_registers=mddi_registers, mddi_client_registers=mddi_client_registers, gpio_input_bits=gpio_input_bits, mdp_registers=mdp_registers, mdp_debug_bus=mdp_debug_bus, flash_type_bit0=flash_type_bit0, nand_controller=nand_controller, nand_select_word=nand_select_word, i2c_status_word=i2c_status_word, clock_reset_c_word=clock_reset_c_word, i2c_tsc2007_result=i2c_tsc2007_result) if early_irq else None
    secondary_gpio = SecondaryGPIORegisters(gpio_input_bits) if gpio_setup else None
    if gpio_input_bits and 6 in gpio_input_bits and pic_trigger_word is None:
        raise ValueError('GPIO bank 6 input lives in the secondary PIC window, which needs pic_trigger_word')
    secondary_pic = (SecondaryPICRegisters(pic_trigger_word, (gpio_input_bits or {}).get(6))
                     if pic_trigger_word is not None else None)
    auxiliary_clock = AuxiliaryClockInit(aux_clock94_bits, aux_clock90_bits, aux_clock04_bits, dmov_clock_bits, hw_misc_word, ssbi_busy_bit0, BbrxRegisters(bbrx_registers) if bbrx_registers is not None else None, mdsp_clocks_off, rf_pdm_control_word is not None, RTR6285Registers(rtr6285_registers) if rtr6285_registers is not None else None, sleepctl_status) if clock_boot_bits is not None else None
    dmov_bus = DMOVBusControl(dmov_bus_bits, dmov_debug_bit0, dmov_start_status_bits) if dmov_bus_bits is not None else None
    if (co_host_status or ma_registers is not None) and not early_irq:
        raise ValueError('--co-host-status/--ma-reg need the external Co window (--early-irq)')
    external_co = ExternalCoPorts(co_registers, co_host_status, ma_registers, ma_power_ready, ma_intermediate_registers) if early_irq else None
    uim = UIMInitializationRegisters(uim_no_card, uim_status_word) if early_irq else None
    if nand_pdl_payloads and not nand_mibib_from_pdl:
        raise ValueError('--nand-pdl-payloads requires --nand-mibib-from-pdl')
    if nand_erased and nand_mibib_from_pdl:
        raise ValueError('Choose --nand-erased or --nand-mibib-from-pdl')
    if (nand_erased or nand_mibib_from_pdl) and nand_registers is None:
        raise ValueError('NAND array requires the NAND controller window (--nand-reg)')
    if nand_registers is not None and not (irq and irq.nand_status):
        raise ValueError('NAND register hypotheses require --nand-controller')
    nand_image = reconstruct_mibib(firmware) if nand_mibib_from_pdl else None
    if nand_pdl_payloads:
        nand_image = load_pdl_payloads(nand_image, firmware)
    qdsp = QDSPControl(qdsp_boot_handshake) if qdsp_control else None
    if (mdsp_start_ack is not None or mdsp_mailbox_ack) and not mdsp_control:
        raise ValueError('mDSP start/mailbox acknowledgement requires --mdsp-control')
    if mdsp_module_ack and not (mdsp_mailbox_ack and early_irq):
        raise ValueError('--mdsp-module-ack needs --mdsp-mailbox-ack and the PIC model (--early-irq)')
    mdsp = MDSPControl(mdsp_start_ack, mdsp_mailbox_ack, mdsp_module_ack, mdsp_gsm_ready, mdsp_wcdma_ready, mdsp_sync_done, mdsp_sync_status_ok, mdsp_search_done is not None) if mdsp_control else None
    if nv_dump is not None and firmware.sha256 != S0189128_SHA:
        raise ValueError('--nv-dump hooks S0189128 addresses (nvio_read_item)')
    nv_override = NVDumpOverride.load(nv_dump) if nv_dump is not None else None
    usb = USBStartupControl(usb_phy_a68_bits, usb_phy_registers, usb_phy_function_control, usb_controller_reset, usb_otgsc_word, usb_mode_register, usb_portsc_controls, usb_phy_vendor_writes, usb_interrupt_mask, usb_caplength_byte, usb_hciversion_halfword, usb_hcsparams_word, usb_hwdevice_word, usb_portsc_status, usb_ahb_config, usb_phy_interface_control, usb_lpm_command_bits) if usb_controller else None
    usb_secondary = USBSecondaryCommand(usb_secondary_command_word, usb2_capability, usb2_controller_reset, usb2_host_operational, usb2_portsc_status) if usb_secondary_command_word is not None else None
    sdcc = SDCCController(sdcc_no_card) if sdcc_controller else None
    nand = NANDController(irq.nand_status, nand_registers, nand_erased, nand_image) if nand_registers is not None else None
    i2c_control = I2CControllerRegisters(i2c_control_words) if i2c_control_words is not None else None
    clock_gate = ClockGateInit() if clock_boot_bits is not None and firmware.sha256 == S0189128_SHA else None
    if rf_pdm_control_word is not None and cgc_initial_word is None:
        raise ValueError('--rf-pdm-control-word requires the CGC bank model (--cgc-initial-word)')
    if rf_lna_writes and cgc_initial_word is None:
        raise ValueError('--rf-lna-writes requires the CGC bank model (--cgc-initial-word)')
    cgc_banks = [ClockCGCRegisters(base, cgc_initial_word, rf_pdm_control_word, rf_lna_writes and base == 0x90001000)
                 for base in (0x90000000, 0x90001000, 0x90002000, 0x90003000, 0x90006000)] if cgc_initial_word is not None else []
    rxfe = None
    if rf_rxfe_latches is not None:
        if not cgc_banks or auxiliary_clock is None:
            raise ValueError('--rf-rxfe-latches requires the CGC banks and auxiliary clock model')
        rxfe = RXFELatches(rf_rxfe_latches)
        for device in (*cgc_banks, auxiliary_clock):
            device.windows += (rxfe,)
    tx_status = None
    if mddi_list_delay is not None:
        if not (irq and irq.mddi_host):
            raise ValueError('--mddi-list-delay needs the MDDI host model')
        irq.mddi_host.set_list_delay(mddi_list_delay, lambda: report['instructions'])
    if mddi_short_list_delay is not None:
        if mddi_list_delay is None:
            raise ValueError('--mddi-short-list-delay needs --mddi-list-delay')
        irq.mddi_host.set_short_list_delay(mddi_short_list_delay)
    touch_state = None
    if ma_irq is not None:
        if not (external_co and irq and irq.gpio_interrupt and exceptions):
            raise ValueError('--ma-irq needs the external Co window, --gpio-setup and --exceptions')
        external_co.enable_irq(ma_irq, lambda: report['instructions'])
        irq.gpio_interrupt.enable_pending()
    ma_irq_state = dict(entries=0, latched=0)
    if touch_press is not None:
        keys = {'at', 'release', 'x', 'y', 'z1', 'z2'}
        if not isinstance(touch_press, dict) or set(touch_press) not in (keys, keys | {'x2', 'y2'}, keys | {'path'}):
            raise ValueError(f'--touch-press needs exactly {sorted(keys)}, optionally with x2 and y2 (drag) or path (polyline)')
        if 'path' in touch_press and not (
                isinstance(touch_press['path'], (list, tuple)) and len(touch_press['path']) >= 2
                and all(isinstance(p, (list, tuple)) and len(p) == 2 for p in touch_press['path'])
                and tuple(touch_press['path'][0]) == (touch_press['x'], touch_press['y'])):
            raise ValueError('--touch-press path needs at least two [x, y] points, starting at (x, y)')
        if not 0 <= touch_press['at'] < touch_press['release']:
            raise ValueError('--touch-press needs 0 <= at < release')
        if not (irq and irq.i2c_slaves and TSC_ADDRESS in irq.i2c_slaves.slaves):
            raise ValueError('--touch-press needs the TSC2007 model (--i2c-tsc2007-result)')
        if not (secondary_gpio and 3 in secondary_gpio.input_bits and secondary_pic):
            raise ValueError('--touch-press needs GPIO bank 3 input bits and the secondary PIC')
        irq.i2c_slaves.slaves[TSC_ADDRESS].press(*(touch_press[k] for k in ('x', 'y', 'z1', 'z2')))
        for point in (drag_points(touch_press) if {'x2', 'path'} & set(touch_press) else ()):
            irq.i2c_slaves.slaves[TSC_ADDRESS].press(*point, touch_press['z1'], touch_press['z2'])
        irq.i2c_slaves.slaves[TSC_ADDRESS].release()  # values validated; held from 'at' on
        secondary_pic.gpio_interrupt.enable_pending()
        touch_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, level=None)
    key_state = None
    if key_press is not None:
        if not isinstance(key_press, dict) or set(key_press) != {'at', 'release', 'key'}:
            raise ValueError('--key-press needs exactly at, release and key')
        if key_press['key'] not in KEY_MATRIX or not 0 <= key_press['at'] < key_press['release']:
            raise ValueError(f'--key-press key must be one of {[hex(k) for k in KEY_MATRIX]}, 0 <= at < release')
        if not (secondary_pic and secondary_gpio and gpio_input_bits and 6 in gpio_input_bits):
            raise ValueError('--key-press needs the secondary PIC/GPIO models and gpio_input_bits[6]')
        secondary_pic.__dict__['column_latches'] = secondary_gpio.latches
        secondary_pic.gpio_interrupt.enable_pending()
        key_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, levels={})
    if mdp_script_done:
        if not (irq and irq.mdp):
            raise ValueError('--mdp-script-done needs the MDP window (--mdp-reg)')
        irq.mdp.enable_script_done()
    if rf_tx_status is not None:
        if not cgc_banks or not 0 <= rf_tx_status <= 0xFFFFFFFF:
            raise ValueError('--rf-tx-status needs the CGC banks and a 32-bit word')
        # rfagc_is_tx_on (0x0123B4E8) returns bit 0 of 0x90001470 (virtual 0xFB801470).
        tx_status = ReadOnlyWord(0x90001470, rf_tx_status)
        for device in cgc_banks:
            device.windows += (tx_status,)
    sbi_hwreq = None
    if sbi_hw_request:
        if auxiliary_clock is None or uim is None:
            raise ValueError('--sbi-hw-request requires the auxiliary clock and UIM register models')
        sbi_hwreq = SBIHwRequestEnable()
        for device in (auxiliary_clock, uim):
            device.windows += (sbi_hwreq,)
    if pic_raw_status:
        if irq is None:
            raise ValueError('--pic-raw-status requires the PIC model (--early-irq)')
        irq.raw_status_from_model = True
    if gstmr_count_word is not None:
        if not cgc_banks:
            raise ValueError('--gstmr-count-word requires the CGC bank model (--cgc-initial-word)')
        cgc_banks[-1].set_gstmr_count(gstmr_count_word)
    memory_refresh = MemoryRefreshRegisters() if mclk_initial_word is not None else None
    if watchdog and not slow_counter:
        raise ValueError('Watchdog service requires the slow counter register window')
    counter = SlowCounter(lambda: report['instructions'], watchdog=watchdog, mao_irq_word=mao_irq_word, timer_write_status_bit0=timer_write_status_bit0, ssbi_busy_bit0=ssbi_busy_bit0, pmic=PMICRegisters(pmic_registers, pmic_fill) if pmic_registers is not None else None) if slow_counter else None
    if counter_scale is not None:
        if counter is None:
            raise ValueError('--counter-scale needs --slow-counter')
        counter.set_scale(counter_scale)
    if halt_skip is not None and (halt_skip <= 0 or not (irq and counter and timer_irq)):
        raise ValueError('--halt-skip needs a positive limit, --early-irq, --slow-counter and --timer-irq')
    idle_skip_pcs = frozenset(idle_skip_pcs or ())
    if idle_skip_pcs and halt_skip is None:
        raise ValueError('--idle-skip-pc needs --halt-skip')
    halt_skip_state = dict(skips=0, skipped=0, refused=0, largest=0, last=None, idle_pc_requests=0)
    if adie_adc_codes is not None:
        if not (counter and counter.ssbi_channels and counter.ssbi_channels.adie):
            raise ValueError('--adie-adc-code needs the PMIC/ADIE SBI model (--slow-counter --pmic-reg)')
        counter.ssbi_channels.adie.set_adc(adie_adc_codes, counter.ssbi_channels.pmic)
    if adie_registers is not None:
        if not (counter and counter.ssbi_channels and counter.ssbi_channels.adie):
            raise ValueError('--adie-reg needs the PMIC/ADIE SBI model (--slow-counter --pmic-reg)')
        counter.ssbi_channels.adie.seed(adie_registers)
    power_state = None
    if power_key_press is not None:
        if not isinstance(power_key_press, dict) or set(power_key_press) != {'at', 'release'}:
            raise ValueError('--power-key-press needs exactly at and release')
        if not 0 <= power_key_press['at'] < power_key_press['release']:
            raise ValueError('--power-key-press needs 0 <= at < release')
        if not (irq and secondary_pic and counter and getattr(counter, 'ssbi_channels', None)
                and pmic_registers is not None):
            raise ValueError('--power-key-press needs the PIC models and the PMIC model (--pmic-reg)')
        counter.ssbi_channels.pmic.enable_power_key()
        secondary_pic.gpio_interrupt.enable_pending()
        power_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, level=None)
    led_matrix = attach_led_matrix(irq)
    cover_state = None
    if cover_switch is not None:
        if not isinstance(cover_switch, dict) or set(cover_switch) != {'at', 'level'} or cover_switch['level'] not in (0, 1):
            raise ValueError('--cover-switch needs exactly at and level (0 or 1)')
        if not (secondary_pic and secondary_gpio and 2 in secondary_gpio.input_bits):
            raise ValueError('--cover-switch needs the secondary GPIO model with gpio_input_bits[2]')
        secondary_pic.gpio_interrupt.enable_pending()
        cover_state = dict(changes=0, changed_at=None, irq_entries=0, level=None)
    if irq and counter and pmic_registers is not None:
        irq.sbi_completion = counter.ssbi_channels.completion_status
    if watchdog:
        report['assumptions'].append('Watchdog service writes counted; expiry/reset not modeled')
    if irq:
        report['assumptions'].append('Partial SURF interrupt setup registers; no IRQ delivery')
    if gpio_setup:
        report['assumptions'].append('Inferred GPIO indexed configuration and written-register readback; no external pin levels or GPIO IRQ')
    if gpio_drive_reset is not None:
        report['assumptions'].append(f'Unverified initial GPIO drive-strength code {gpio_drive_reset} for 108 pins; electrical drive current not calibrated')
    if clock_misc_reset is not None:
        report['assumptions'].append(f'Unverified initial misc clock register 0x80000014={clock_misc_reset:#x}; no frequencies or PLL status modeled')
    if clock_boot_bits is not None:
        report['assumptions'].append(f'Unverified initial clock retained bits {clock_boot_bits:#x} within mask 0x00160000; other word0 bits and discarded word4/word158 and auxiliary init reads represented by zero; no clock frequencies modeled')
    if pll_initial_mode is not None:
        report['assumptions'].append(f'Unverified initial mode {pll_initial_mode} for four PLL control words; register readback only, no lock status or frequency modeled')
    if mclk_initial_word is not None:
        report['assumptions'].append(f'Unverified initial MCLK words 0x104/0x108/0x21C={mclk_initial_word:#x}; no frequency modeled')
    if mclk_divider_bits is not None:
        report['assumptions'].append(f'Unverified initial divider bits 0x80000118={mclk_divider_bits:#x} within mask 0x3FFFFFC0; low six bits represented by zero before replacement')
    if aux_clock94_bits is not None:
        report['assumptions'].append(f'Unverified initial preserved auxiliary clock bits 0x90005094={aux_clock94_bits:#x} within 0x3FF3FFFF; discarded bits represented by zero')
    if aux_clock90_bits is not None:
        report['assumptions'].append(f'Unverified initial preserved auxiliary clock bits 0x90005090={aux_clock90_bits:#x} within 0x0018FFFF; overwritten initial bits represented by zero')
    if aux_clock04_bits is not None:
        report['assumptions'].append(f'Unverified initial auxiliary clock bits 0x90005004={aux_clock04_bits:#x} within 0x3; guest writes retained, other bits always cleared by observed stores; gate effects not modeled')
    if i2c_control_words is not None:
        report['assumptions'].append('Unverified initial 16-bit I2C control words at 0x30030000: ' + ', '.join(f'{a:#x}={v:#x}' for a, v in sorted(i2c_control_words.items())) + '; writes read back; bus transfers, hardware effects and IRQs not modeled')
    if clock_reset_word is not None:
        report['assumptions'].append(f'Unverified initial clock reset word 0x80000008={clock_reset_word:#x}; writes read back; physical reset effects not modeled')
    if mddi_registers is not None:
        report['assumptions'].append('MDDI host at physical 0x80000800 via guest page-table alias 0xFAF00800; unverified initial words ' + (', '.join(f'+{a:#x}={v:#x}' for a, v in sorted(mddi_registers.items())) or 'none') + '; guest writes read back except command-like +0x00; forward link lists complete immediately (packets not executed), INT write-one-to-clear, STAT only LINK_ACTIVE after command 0x900; INT&INTEN delivered as PIC vector 40 only at idle PC 0xF000816C; reverse packets and DMA not modeled')
    if hw_revision_word is not None:
        report['assumptions'].append(f'Unverified chip revision word 0x80000A40={hw_revision_word:#010x} (version {hw_revision_word >> 28}, part {(hw_revision_word >> 12) & 0x1FFF:#x}); not read from hardware')
    if adie_a04_bits is not None:
        report['assumptions'].append(f'Unverified initial ADIE control 0x80000A04 bits {adie_a04_bits:#x} within 0x3EFBF; guest writes read back; discarded 0x80000A34 loads represented by zero; analog effects not modeled')
    if clock_a00_bit0 is not None:
        report['assumptions'].append(f'Unverified clock status 0x80000A00 bit 0={clock_a00_bit0} at verified S0189128 PC 0x18105CC; selects whether clock regime 0x28 call runs; upper bits represented by zero')
    if clock_boot_bits is not None and early_irq:
        report['assumptions'].append('Write-only 0x80000260 accepts AMSS RAM-shadow stores; no readback or hardware effect modeled')
    if clock_inversion_word is not None:
        report['assumptions'].append(f'Unverified initial inversion words 0x80000124/0x80000128={clock_inversion_word:#x}; physical signal inversion not modeled')
    if pic_control_bits is not None:
        report['assumptions'].append(f'Unverified initial PIC control 0x8000046C preserved bits {pic_control_bits:#x} within 0x6; overwritten bits represented by zero; IRQ delivery not modeled')
    if pic_trigger_word is not None:
        report['assumptions'].append(f'Unverified initial PIC trigger words 0x80000460/464/468/470 and 0x840005F4/580/57C={pic_trigger_word:#x}; input signals and IRQ delivery not modeled')
    if mao_irq_word is not None:
        report['assumptions'].append(f'Unverified initial MAO interrupt words 0x80005328/0x8000532C={mao_irq_word:#x}; control writes retained, pending state and IRQ delivery not modeled')
    if dmov_clock_bits is not None:
        report['assumptions'].append(f'Unverified initial DMOV clock bits 0x90005838={dmov_clock_bits:#x} within 0x3FC; replaced bits represented by zero; frequencies and device readiness not modeled')
    if dmov_bus_bits is not None:
        report['assumptions'].append(f'Unverified initial DMOV bus bits 0x904003D8={dmov_bus_bits:#x} within 0xFFFFFC00; replaced low bits represented by zero; transfers and hardware effects not modeled')
    if dmov_debug_bit0 is not None:
        report['assumptions'].append(f'Unverified DMOV DBG_0 bit 0={dmov_debug_bit0} for eight channels at verified bit-test sites; upper bits represented by zero, hardware status/error generation not modeled')
    if dmov_start_status_bits is not None:
        report['assumptions'].append(f'Unverified DMOV channel-start STATUS bits {dmov_start_status_bits:#x} within 0xF8000000 at verified PC 0x14EAE32; lower bits represented by zero; applies to channel/SDc indices 0..7/0..3; FIFO contents and hardware status generation not modeled')
    if sleepctl_status is not None:
        report['assumptions'].append(f'Experimental sleep controllers 0x90005200+n*0x44: static status +0x24 = {sleepctl_status:#x}; writes to +0x0C/+0x14 acknowledged immediately in +0x10/+0x18 bit 0; sleep timers and IRQs not modeled')
    if rtr6285_registers is not None:
        report['assumptions'].append('Unverified RTR6285 register hypotheses ' + (', '.join(f'{a:#04x}={v:#04x}' for a, v in sorted(rtr6285_registers.items())) or 'none') + '; aux SBI channel 1 routed to RTR6285 (inferred from rtr6285_* call chain); transfers complete immediately; written bytes read back; RF/analog effects and calibration not modeled')
    if bbrx_registers is not None:
        report['assumptions'].append('Unverified BBRX register hypotheses ' + ', '.join(f'{a:#04x}={v:#04x}' for a, v in sorted(bbrx_registers.items())) + '; aux SBI channel 2 transfers complete immediately with representative done bit in 0x90005614; written bytes read back; analog effects not modeled')
    if pmic_registers is not None:
        report['assumptions'].append('Unverified PMIC register hypotheses ' + ', '.join(f'{a:#04x}={v:#04x}' for a, v in sorted(pmic_registers.items())) + (f'; all other registers {pmic_fill:#04x}' if pmic_fill is not None else '') + '; SBI transfers complete immediately with representative status 0xF at 0x80000494; written bytes read back; analog effects not modeled')
    if ssbi_busy_bit0 is not None:
        report['assumptions'].append(f'Unverified SSBI-like channel busy bit 0={ssbi_busy_bit0} at verified polls 0xFC2124/0xFC2120 (0 ready, 1 times out after 100 tries); physical serial timing and IRQs not modeled; register transfers require explicitly configured slave models')
    if hw_misc_word is not None:
        report['assumptions'].append(f'Unverified initial hw_misc words 0x90005808/0x9000580C={hw_misc_word:#x} masked by preserved 0x00FFCD87/0x30000000; discarded 0x90005830 read represented by zero; guest writes retained for readback; hardware effects not modeled')
    if timer_write_status_bit0 is not None:
        report['assumptions'].append(f'Unverified timer write status 0x800054C0 bit 0={timer_write_status_bit0} after compare write at verified PC 0x2EE94D8; no hardware synchronization, expiration or IRQ generation modeled')
    if counter:
        report['assumptions'].append('Inferred free-running counter: one tick per 128 observed instructions, uncalibrated')

    def record_pic_event(device, offset, event):
        if device is irq and (0x400 <= offset <= 0x47C or offset in (0x49C, 0x4A0, 0x4A4, 0x4A8)):
            trace_events = report['pic_trace']['events']
            if len(trace_events) < 1024:
                trace_events.append(dict(event, instruction_count=report['instructions']))
            else:
                report['pic_trace']['dropped'] += 1

    # Differential MMIO trace (tooling, no guest effect): the Rust port writes the same lines.
    mmio_trace = open(os.environ['SKYEMU_MMIO_TRACE'], 'w', encoding='ascii') if os.environ.get('SKYEMU_MMIO_TRACE') else None

    trace_blocks = mmio_trace is not None and bool(os.environ.get('SKYEMU_TRACE_BLOCKS'))

    def attach_device(device):
        def io_read(engine, offset, size, _):
            event = dict(operation='read', address=device.base+offset, size=size,
                         pc=engine.reg_read(UC_ARM_REG_PC))
            try:
                if device is usb and not (event['pc'] == 0x01B086D6 and (offset == 0x170
                                         or usb.otgsc is not None and offset == 0x1A4
                                         or usb.mode is not None and offset == 0x1A8
                                         or usb.interrupt_mask is not None and offset == 0x148
                                         or usb_hcsparams_word is not None and offset == 0x104
                                         or usb_hwdevice_word is not None and offset == 0x00C
                                         or usb_portsc_status is not None and offset == 0x184
                                         or usb_controller_reset and offset == 0x140)
                                         or usb.ahb_words and offset in usb.ahb_words and event['pc'] in usb.RMW_READ_PCS
                                         or usb.portsc_status is not None and offset == 0x184 and event['pc'] == 0x01B0873A
                                         or usb.lpm_command_bits and offset == 0x140 and event['pc'] == 0x01B0873A
                                         or event['pc'] == 0x01B0871E and (usb_controller_reset and offset == 0x140
                                                                           or usb.otgsc is not None and offset == 0x1A4
                                                                           or usb.portsc_controls and offset == 0x184)
                                         or usb_caplength_byte is not None and event['pc'] == 0x01B086B6 and offset == 0x100
                                         or usb_hciversion_halfword is not None and event['pc'] == 0x01B086C6 and offset == 0x102):
                    raise UnsupportedRegister('Unsupported USB read register/site pair')
                if device is irq and offset in (0x4A4, 0x4A8):
                    site, caller = {0x4A4: (0xE82CC2, 0x2E58AF5), 0x4A8: (0xE82CB8, 0x2E58AE9)}[offset]
                    extra_caller = offset == 0x4A8 and engine.reg_read(UC_ARM_REG_LR) == 0x5D084B
                    if firmware.sha256 != S0189128_SHA or event['pc'] != site or (engine.reg_read(UC_ARM_REG_LR) != caller and not extra_caller):
                        raise UnsupportedRegister('PIC word outside verified trace or empty-stack check')
                if device is irq and offset in (0x49C, 0x4A0) and (event['pc'] not in {0x49C: (0xF00130D4,), 0x4A0: (0xF0013160, 0xE82722)}[offset] or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('PIC source/next-vector read outside verified sites')
                if device is counter and offset == 0x4C0 and (event['pc'] != 0x2EE94D8 or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('Timer status read outside verified post-write site')
                if device is clock_gate and offset not in clock_gate.STMR_EVENT_WORDS and not (wcdma_stmr_events and offset in clock_gate.stmr_event_offsets()) and not clock_gate.owns_window(offset) and not (wcdma_stmr_running and offset in clock_gate.STMR_LATCH_WORDS) and event['pc'] not in (0x180F29A, 0x01E3C42C, 0x01E3C4D4):
                    raise UnsupportedRegister('Clock-gate read outside verified discarded-load site')
                if device is irq and offset == 0x494 and (event['pc'] != 0xFC2176 or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('SBI completion status read outside verified poll site')
                if device is counter and offset & 0xFF == 0x10 and offset < 0x300 and (event['pc'] != 0xFC240A or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('SBI read data outside verified site')
                if device is auxiliary_clock and offset == 0x614 and (event['pc'] != 0xFC2162 or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('Aux SBI done status read outside verified poll site')
                if (device is auxiliary_clock and 0x580 <= offset < 0x600 and (offset - 0x580) % 0x28 == 0x1C
                        and (event['pc'] != 0xFC23FE or firmware.sha256 != S0189128_SHA)):
                    raise UnsupportedRegister('Aux SBI read data outside verified site')
                if device is irq and offset == 0xA00 and (event['pc'] != 0x18105CC or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('Clock status 0x80000A00 read outside verified bit-0 test site')
                if device is usb and (offset, size, event['pc']) == (0x184, 4, 0x01B0871E):
                    value = usb.read_portsc_masked(engine.reg_read(UC_ARM_REG_R2))
                elif device is usb_secondary:
                    value = device.read(offset, size, event['pc'])
                elif device is irq and usb and offset == 0xA68:
                    value = usb.read_phy_control(offset, size, event['pc'])
                elif device is dmov_bus and event['pc'] in (0x14EAE32, 0x14EAE86) and firmware.sha256 == S0189128_SHA:
                    value = device.read(offset, size, start_status_read=event['pc'] == 0x14EAE32,
                                        discarded_start_fifo=event['pc'] == 0x14EAE86)
                elif (device is dmov_bus and event['pc'] in (0x1E4182A, 0x1E41950)
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, debug_bit0_read=True)
                elif (device is dmov_bus and event['pc'] in (0x14EAD7E, 0x14EAD84)
                        and firmware.sha256 == S0189128_SHA):
                    kind = 'status' if event['pc'] == 0x14EAD7E else 'result'
                    value = device.read(offset, size, discarded_channel_read=kind)
                elif (rf_lna_writes and device in cgc_banks and event['pc'] in ClockCGCRegisters.LNA_DISCARDED_READS
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read_lna_discarded(offset, size, event['pc'])
                elif device is clock_gate and event['pc'] in (0x01E3C42C, 0x01E3C4D4):
                    value = device.read_rxf_discarded(offset, size)
                elif (device is dmov_bus and event['pc'] == 0x1E41B98 and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_ci_read=True)
                elif (device is auxiliary_clock and event['pc'] in (0x56DD56, 0x56DD68)
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_pulse=True)
                elif ((device is counter and event['pc'] == 0xFC2124 or device is auxiliary_clock and event['pc'] == 0xFC2120)
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, busy_poll=True)
                elif (device is irq and offset == 0xA34 and event['pc'] in (0x245F27E, 0x245F3EC)
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_adie=True)
                elif (device is counter and event['pc'] == 0xFC1F2E and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_channel=True)
                elif (device is auxiliary_clock and offset == 0x830 and event['pc'] == 0x2DE7578
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_hw_misc=True)
                elif (device is auxiliary_clock and event['pc'] == 0x56C72A
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, discarded_clear=True)
                elif (device is irq and offset == 0x274 and event['pc'] == 0x219D78
                        and firmware.sha256 == S0189128_SHA):
                    value = device.read(offset, size, flash_type_read=True)  # flash_msm_get_device_type
                elif device is irq and offset == 0x4A8 and engine.reg_read(UC_ARM_REG_LR) == 0x5D084B:
                    value = device.read(offset, size, empty_pic_stack=True)
                else:
                    value = device.read(offset, size)
                event['value'] = value
                if device is usb and diagnostics and (offset == 0x1A4 or 0x100 <= offset < 0x140):
                    samples = usb_otgsc_trace if offset == 0x1A4 else usb_capability_trace
                else:
                    samples = None
                if samples is not None and len(samples) < 32:
                    sample = dict(event, lr=engine.reg_read(UC_ARM_REG_LR), sp=engine.reg_read(UC_ARM_REG_SP))
                    try:
                        sample['stack_words'] = list(struct.unpack('<16I', guest_bytes(sample['sp'], 64)))
                    except (UcError, ValueError) as error:
                        sample['stack_error'] = str(error)
                    samples.append(sample)
            except UnsupportedRegister as error:
                event['error'] = str(error)
                report['stop'] = 'unsupported_register'
                report['unsupported_register'] = event
                engine.emu_stop()
                value = 0
            if mmio_trace is not None:
                mmio_trace.write(f"{report['instructions']} R {event['address']:#010x} {size} "
                                 + (f"{value:#x}" if 'error' not in event else 'error') + f" {event['pc']:#010x}\n")
            record_pic_event(device, offset, event)
            if len(report['mmio']) < 256:
                report['mmio'].append(event)
            return value

        def io_write(engine, offset, size, value, _):
            event = dict(operation='write', address=device.base+offset, size=size,
                         value=value, pc=engine.reg_read(UC_ARM_REG_PC))
            if mmio_trace is not None:
                mmio_trace.write(f"{report['instructions']} W {event['address']:#010x} {size} {value:#x} {event['pc']:#010x}\n")
            try:
                if device is usb and event['pc'] != 0x01B0870C and not (
                        offset in usb.ahb_words and event['pc'] in (0x01B0873E, 0x01B08764, 0x01B0878E)
                        or offset == 0x184 and usb.portsc_status is not None and event['pc'] == 0x01B0873E
                        or offset == 0x140 and usb.lpm_command_bits and event['pc'] == 0x01B0873E):
                    raise UnsupportedRegister('USB startup write outside verified HAL_hsusb_Write32')
                if device is counter and offset == 0x4C4 and (event['pc'] != 0x2EE94D6 or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('Timer compare write outside verified site')
                if device is clock_gate and offset not in clock_gate.STMR_EVENT_WORDS and not (wcdma_stmr_events and offset in clock_gate.stmr_event_offsets()) and not clock_gate.owns_window(offset) and not (wcdma_stmr_running and offset in clock_gate.STMR_LATCH_WORDS) and event['pc'] not in ((0x180F3F0, 0x01E3C91E, 0x01E3C92C) if offset == 0x970 else (0x180F2A0, 0x01E3C42E, 0x01E3C4D6)):
                    raise UnsupportedRegister('Clock-gate write outside verified full-store site')
                if device is auxiliary_clock and offset == 0xC and (
                        event['pc'] not in (0x56DD5A, 0x56DD6A) or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('Clock pulse write outside verified sites')
                if device is dmov_bus and offset in device.ci_offsets and (
                        event['pc'] not in (0x1E41B94, 0x1E41B4E) or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('DMOV CI write outside verified sites')
                if device is dmov_bus and offset == 0x3D0 and (
                        event['pc'] not in (0x1E4179A, 0x1E417AC) or firmware.sha256 != S0189128_SHA):
                    raise UnsupportedRegister('DMOV device initialization write outside verified sites')
                if device is usb_secondary:
                    device.write(offset, size, value, event['pc'])
                elif device is irq and usb and offset == 0xA68:
                    usb.write_phy_control(offset, size, value, event['pc'])
                elif device is irq and qdsp_boot_handshake and offset in (0xA38, 0xA3C):
                    qdsp.write_arm_control(offset, size, value, event['pc'])
                elif device is dmov_bus and event["pc"] in (0x1E41922, 0x1E4196C):
                    if firmware.sha256 != S0189128_SHA:
                        raise UnsupportedRegister("DMOV debug command requires verified firmware")
                    device.write(offset, size, value, debug_control=True)
                elif device is dmov_bus and event['pc'] in (0x1E418BE, 0x1E41906):
                    if firmware.sha256 != S0189128_SHA:
                        raise UnsupportedRegister('DMOV channel configuration requires verified firmware')
                    device.write(offset, size, value, channel_control=True)
                else:
                    device.write(offset, size, value)
            except UnsupportedRegister as error:
                event['error'] = str(error)
                report['stop'] = 'unsupported_register'
                report['unsupported_register'] = event
                engine.emu_stop()
            record_pic_event(device, offset, event)
            if len(report['mmio']) < 256:
                report['mmio'].append(event)

        uc.mmio_map(device.base, device.size, io_read, None, io_write, None)

    for device in (usb_secondary, usb, sdcc, irq, nand, qdsp, mdsp, counter, secondary_gpio, secondary_pic, auxiliary_clock, clock_gate, memory_refresh, dmov_bus, i2c_control, uim, external_co, *cgc_banks):
        if device:
            attach_device(device)
    if irq and irq.mddi_host:
        # MDDI host DMA reads link lists and writes the reverse buffer in guest RAM.
        def mddi_dma_read(address, n):
            try:
                return bytes(uc.mem_read(address, n))
            except UcError as error:
                raise UnsupportedRegister(f'MDDI DMA read {address:#x}/{n:#x}: {error}') from error

        irq.mddi_host.memory = (mddi_dma_read,
                                lambda address, data: uc.mem_write(address, data))
    report['instruction_trace'] = dict(every=trace_every, all_instruction_attempts_counted=True,
                                     self_branch_detection_sampled=trace_every != 1,
                                     system_instruction_log_sampled=trace_every != 1)
    trace = deque(maxlen=64)
    memory_fill_tail = deque(maxlen=32)
    qdsp_ready_trace = []
    usb_context_trace = []
    usb_otgsc_trace = []
    usb_capability_trace = []
    decoders = {False: Cs(CS_ARCH_ARM, CS_MODE_ARM), True: Cs(CS_ARCH_ARM, CS_MODE_THUMB)}
    for decoder in decoders.values():
        decoder.detail = True

    @lru_cache(maxsize=16384)
    def decode_instruction(raw, address, thumb):
        # Bytes remain in the key: self-modifying guest code cannot reuse stale decoding.
        return next(decoders[thumb].disasm(raw, address), None)
    last_instruction = None
    resume_exception = False
    started = time.monotonic()

    def cp(crn):
        return uc.cpr_read(15, 0, crn, 0, 0, 0, False)

    def instruction_physical(address):
        # Debugger reads use physical addresses even when guest execution uses MMU.
        if not cp(1) & 1:
            return address
        table = cp(2) & 0xFFFFC000
        desc = struct.unpack('<I', uc.mem_read(table + (address >> 20) * 4, 4))[0]
        if desc & 3 == 2:
            return (desc & 0xFFF00000) | (address & 0xFFFFF)
        if desc & 3 == 1:
            small = struct.unpack('<I', uc.mem_read((desc & 0xFFFFFC00) + ((address >> 12) & 255)*4, 4))[0]
            if small & 3 == 1:
                return (small & 0xFFFF0000) | (address & 0xFFFF)
            if small & 3 == 2:
                return (small & 0xFFFFF000) | (address & 4095)
        raise ValueError(f'Unsupported observer translation for {address:#x}: {desc:#x}')

    def guest_bytes(address, size):
        # One translation per 1 KiB run (the smallest mapping the walker returns is a 4 KiB page,
        # so a run never crosses a mapping boundary); was one per byte, a hot spot in fast runs.
        out = bytearray()
        while size > 0:
            chunk = min(size, 0x400 - (address & 0x3FF))
            out += uc.mem_read(instruction_physical(address), chunk)
            address, size = address + chunk, size - chunk
        return bytes(out)

    def guest_text(address, limit=80):
        # Log helper only: a printable NUL-terminated string at a guest pointer, else None.
        if address < 0x1000:
            return None
        out = bytearray()
        try:
            for i in range(limit):
                physical = instruction_physical(address+i)
                if any(start <= physical < start + size for start, size in mmio_ranges):
                    return None  # never touch device models from a log helper
                byte = uc.mem_read(physical, 1)[0]
                if byte == 0:
                    break
                if not 32 <= byte < 127:
                    return None
                out.append(byte)
        except (UcError, ValueError):
            return None
        return out.decode('ascii') if len(out) >= 2 else None

    if mdsp:
        mdsp.memory_write = lambda address, data: uc.mem_write(address, data)
        mdsp.memory_read = lambda address, size: bytes(uc.mem_read(address, size))

    if qdsp_boot_handshake:
        qdsp.boot_memory = (lambda address, size: bytes(uc.mem_read(address, size)),
                            lambda address, data: uc.mem_write(address, data))

        def qdsp_boot_profile():
            context = int.from_bytes(guest_bytes(0x05F17C1C, 4), 'little')
            pointer = int.from_bytes(guest_bytes(context+0x3A0, 4), 'little')
            return dict(image=int.from_bytes(guest_bytes(0x0321CCF4, 4), 'little'),
                        virtual=pointer, physical=instruction_physical(pointer))

        qdsp.boot_profile = qdsp_boot_profile

    def diagnostic_snapshot(address):
        event = dict(pc=address, site=DIAGNOSTIC_SITES[address], instruction_count=report['instructions'],
                     registers={f'r{i}': uc.reg_read(UC_ARM_REG_R0+i) for i in range(4)}, strings=[])
        pointers = list(event['registers'].items())
        for label, pointer in list(pointers)[:2]:
            try:
                words = struct.unpack('<8I', guest_bytes(pointer, 32))
                pointers.extend((f'{label}[{i}]', value) for i, value in enumerate(words))
            except (UcError, ValueError):
                pass
        for label, pointer in pointers:
            if pointer < 0x100000:
                continue
            data = bytearray()
            try:
                for i in range(256):
                    value = guest_bytes(pointer+i, 1)[0]
                    if value == 0:
                        break
                    if value not in (9, 10, 13) and not 32 <= value < 127:
                        data.clear()
                        break
                    data.append(value)
            except (UcError, ValueError):
                data.clear()
            if len(data) >= 4:
                event['strings'].append(dict(source=label, address=pointer, text=data.decode('ascii')))
        report['guest_diagnostics'].append(event)
        live('diagnostic', pc=event.get('pc'), strings=[item['text'][:200] for item in event['strings']])

    kernel_samples = []
    kernel_samples_dropped = 0

    def kernel_snapshot(reason):
        nonlocal kernel_samples_dropped
        if not probe_idle_irq:
            return
        if len(kernel_samples) >= 256:
            kernel_samples_dropped += 1
            return
        sample = dict(reason=reason, instruction_count=report['instructions'], words={}, errors={})
        def read_value(address, size=4):
            try:
                value = int.from_bytes(guest_bytes(address, size), 'little')
                sample['words'][f'{address:#x}/{size}'] = value
                return value
            except (UcError, ValueError) as error:
                sample['errors'][f'{address:#x}/{size}'] = str(error)
                return None
        sample['clock'] = read_value(0xF001E56C, 8)
        sample['tick_step'] = read_value(0xF001E664)
        context = read_value(0xF0000008)
        current = read_value(0xF0000024)
        for address in (0xF001C500, 0xF001E64C, 0xF001C968):
            read_value(address)
        # Only follow pointers inside the mapped kernel RAM, never peripheral MMIO.
        if context is not None and 0xF0000000 <= context <= 0xF00FFE00:
            ref = read_value(context + 8)
            for offset in (0x24, 0x40, 0xAC):
                read_value(context + offset)
            if ref is not None and 0xF0000000 <= ref <= 0xF00FFE00:
                read_value(ref + 0xB, 1)
        if current is not None and 0xF0000000 <= current <= 0xF00FFE00:
            for offset in (0xE8, 0xEC):
                read_value(current + offset)
        kernel_samples.append(sample)

    def rex_wait_snapshot(call):
        if (firmware.sha256 != S0189128_SHA or call['instruction_pc'] != 0x197D860
                or call['lr'] != 0x21D62CB):
            return
        tcb = call['registers']['r4']
        saved_sp = call['registers']['r12']
        if not (0x100000 <= tcb <= 0x0FFFFF00 and 0x100000 <= saved_sp <= 0x0FFFFF00):
            return
        wait = dict(tcb=tcb, requested_mask=call['registers']['r7'])
        call['rex_wait'] = wait
        try:
            name = guest_bytes(tcb + 0x78, 12).split(b'\0', 1)[0]
            wait.update(name=name.decode('ascii', errors='backslashreplace'), name_bytes=name.hex(),
                        signals=int.from_bytes(guest_bytes(tcb + 0x18, 4), 'little'),
                        wait_mask=int.from_bytes(guest_bytes(tcb + 0x1C, 4), 'little'),
                        word_20=int.from_bytes(guest_bytes(tcb + 0x20, 4), 'little'),
                        # WaitNotify pushes 40 bytes, rex_wait saves LR at SP+28.
                        caller_return=int.from_bytes(guest_bytes(saved_sp + 68, 4), 'little'))
        except (UcError, ValueError) as error:
            wait['error'] = str(error)

    idle_irq_events = []
    mddi_irq_events = []
    timer_irq_events = []
    timer_irq_state = dict(requests=0, entries=0)
    # GSM frame tick: gstmr_isr (0x005858E0) via tramp 0x1A -> HAL 0x1A -> PIC source 19 (mask 0x80000).
    GSTMR_IRQ_SOURCE = 19
    gstmr_irq_state = dict(period=gstmr_frame_irq, next_at=gstmr_frame_irq or 0, requests=0, entries=0,
                           late_requests=0, first_entry=None)
    if gstmr_frame_irq is not None and (gstmr_frame_irq <= 0 or not early_irq or not pic_raw_status):
        raise ValueError('--gstmr-frame-irq needs a positive period, --early-irq and --pic-raw-status')
    dl_latches = None
    if wcdma_dl_latches is not None:
        if clock_gate is None or not cgc_banks:
            raise ValueError('--wcdma-dl-latches needs the clock-gate model and the CGC banks')
        dl_latches = RXFELatches(wcdma_dl_latches, WCDMA_DL_WINDOWS, ())
        for device in (*cgc_banks, clock_gate):
            device.windows += (dl_latches,)
    if wcdma_stmr_running:
        if clock_gate is None or not slow_counter:
            raise ValueError('--wcdma-stmr-running needs the clock-gate model and the slow counter time base')
        # 128 instructions per 32.768 kHz tick: 10 ms frame = 41943.04 instructions.
        clock_gate.stmr_clock = lambda: report['instructions'] * 307200 * 100 // (128 * 32768) % 307200
    # WCDMA STMR events: enabled events whose firing time the running chip count passes set their
    # line's status and request PIC source 1/2/3; checked every 256 instructions (< one 256-chip
    # unit of about 280 instructions), so no firing time is skipped.
    STMR_EVENT_CHECK = 256
    stmr_event_state = dict(cx8=None, next_check=0, requests=[0, 0, 0], entries=[0, 0, 0], first_entry=None)
    stmr_event_sources = tuple(line['source'] for line in ClockGateInit.STMR_EVENT_LINES)
    search_state = dict(due=[], completed=0)
    if mdsp_search_done is not None and (mdsp_search_done <= 0 or not mdsp_sync_done):
        raise ValueError('--mdsp-search-done needs a positive delay and --mdsp-sync-done')
    if wcdma_stmr_events:
        if not wcdma_stmr_running or not early_irq or not pic_raw_status:
            raise ValueError('--wcdma-stmr-events needs --wcdma-stmr-running, --early-irq and --pic-raw-status')
        clock_gate.stmr_events_modeled = True
    if gstmr_running:
        if not gstmr_frame_irq or gstmr_count_word is not None or not cgc_banks:
            raise ValueError('--gstmr-running needs --gstmr-frame-irq and the CGC banks, and replaces --gstmr-count-word')

        def gstmr_clock():
            # Frame boundaries are the frame-tick requests (next_at - period is the last one).
            elapsed = report['instructions'] - (gstmr_irq_state['next_at'] - gstmr_frame_irq)
            qsymbols = min(max(elapsed, 0) * 5000 // gstmr_frame_irq, 4999)
            return qsymbols, gstmr_irq_state['requests']
        cgc_banks[-1].set_gstmr_running(gstmr_clock)
    undefined_events = []
    next_idle_irq_at = 0
    probe_requests = 0  # experimental-probe requests only; device IRQs (MDDI) also use the PIC model
    if probe_idle_irq:
        report['assumptions'].append('Experimental one-shot external IRQ request at verified S0189128 idle PC 0xF000816C; no automatic timer modeled' if probe_idle_irq_count == 1 else f'Experimental bounded sequence of {probe_idle_irq_count} external IRQ requests at idle; spacing at least {probe_idle_irq_spacing} guest instructions, not calibrated hardware time; no automatic timer modeled')
    if probe_idle_irq_source is not None:
        report['assumptions'].append(f'Explicit experimental PIC source {probe_idle_irq_source}; enable masks respected using 25/26 bank split; low-six-bit source response and guest-recognized no-vector 0x3F after acknowledgement; physical source timing and multi-source arbitration unknown')

    observer_next = [observer_every]
    snapshot_state = dict(pending=snapshot_at is not None, take=False)
    # UI fast path (shortcut, not a model): at the entry of each listed function return the given
    # r0 to LR at once; the function body does not run.
    function_returns = dict(function_returns or {})
    for entry, value in function_returns.items():
        if entry & 1 or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError('function_returns needs even entry addresses and 32-bit return values')
    function_return_hits = {}
    # {entry: (value, code)}: skip only while the guest code at entry starts with these bytes
    # (for code loaded into RAM, e.g. SAPP applets, whose address may differ between runs).
    guarded_returns = {}
    for entry, (value, code) in dict(function_returns_guarded or {}).items():
        code = bytes.fromhex(code) if isinstance(code, str) else bytes(code)
        if entry & 1 or not 0 <= value <= 0xFFFFFFFF or not 4 <= len(code) <= 64:
            raise ValueError('function_returns_guarded needs even entries, 32-bit values and 4..64 code bytes')
        if entry in function_returns:
            raise ValueError(f'{entry:#x} is in both function_returns and function_returns_guarded')
        guarded_returns[entry] = (value, code)
    guarded_hits, guarded_mismatches = {}, {}

    # Live event log (tooling only, no guest effect): JSON lines flushed as they happen, so a long
    # run can be judged before it ends. watch_pcs: {address: label}; stop_at_pcs: addresses that
    # end the run before the instruction there executes.
    watch_pcs = dict(watch_pcs or {})
    stop_at_pcs = frozenset(stop_at_pcs or ())
    watch_hits = {}
    live_file = open(event_log, 'a', encoding='utf-8') if event_log else None
    progress_next = [progress_every or 0]

    def live(kind, **data):
        if live_file is None:
            return
        data = dict(kind=kind, instructions=report['instructions'],
                    seconds=round(time.monotonic() - started, 1), **data)
        live_file.write(json.dumps(data, default=lambda v: hex(v) if isinstance(v, int) else str(v)) + '\n')
        live_file.flush()

    def gpio_trigger(bit, level, last_level, status=TOUCH_GPIO_STATUS, edge=TOUCH_TRIGGER_EDGE,
                     polarity=TOUCH_TRIGGER_POLARITY):
        """Secondary group latch for one pin (group 3 by default): HAL_gpioint_SetTrigger type
        bit = edge (else level), polarity bit = high/rising; a level re-latches after a clear."""
        gpio_irq = secondary_pic.gpio_interrupt
        high = bool(gpio_irq.values.get(polarity, 0) & bit)
        if gpio_irq.values.get(edge, 0) & bit:
            if last_level is not None and level != last_level and level == high:
                gpio_irq.raise_pending(status, bit)
        elif level == high and not gpio_irq.pending[status] & bit:
            gpio_irq.raise_pending(status, bit)

    def group1_deliver(engine, now, source, state):
        """Request PIC vector 43 for a latched, enabled group pin and take the IRQ when unmasked."""
        nonlocal resume_exception
        pic = irq.single_pending
        bank, bit = pic_source_location(GPIO_GROUP1_VECTOR)
        if (secondary_pic.gpio_interrupt.irq_pending() and pic.pending is None and pic.active is None
                and irq.enable[bank] & (1 << bit)):
            pic.request(GPIO_GROUP1_VECTOR)
        if (pic.pending == GPIO_GROUP1_VECTOR and pic.active is None and pic.asserted()
                and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
            event = enter_irq(engine)
            state['irq_entries'] += 1
            event.update(instruction_count=now, source=source,
                         controller_source_known=True, pic_source_hypothesis=GPIO_GROUP1_VECTOR)
            mddi_irq_events.append(event)
            resume_exception = True
            engine.emu_stop()
            return True
        return False

    def service(engine, address):
        """Snapshot, device and IRQ checks before an instruction; True when it stopped or redirected."""
        nonlocal resume_exception, next_idle_irq_at, probe_requests
        if snapshot_requests and not snapshot_state['take']:
            # A caller (the viewer) asked for a snapshot now: saved at this boundary like snapshot_at.
            snapshot_state['request_path'] = snapshot_requests.pop(0)
            snapshot_state['take'] = True
            resume_exception = True
            engine.emu_stop()
            return True
        if snapshot_state['pending'] and report['instructions'] >= snapshot_at:
            # Stop before this instruction is counted or run; the main loop saves and resumes here.
            snapshot_state['pending'] = False
            snapshot_state['take'] = True
            resume_exception = True
            engine.emu_stop()
            return True
        if halt_skip and irq.__dict__.pop('halt_request', False):
            # Halt until interrupt: jump the instruction clock to the nearest event the models
            # schedule, capped at halt_skip; nothing runs meanwhile.
            now = report['instructions']
            pic = irq.single_pending
            candidates = [halt_skip, limit - now]
            ticks = counter.timer_compare.ticks_until_due()
            if ticks is not None:
                candidates.append(counter.instructions_until_tick(ticks))
            if gstmr_frame_irq:
                candidates.append(gstmr_irq_state['next_at'] - now)
            if touch_state is not None and touch_press is not None:
                if touch_state['phase'] == 'waiting':
                    candidates.append(touch_press['at'] - now)
                elif touch_state['phase'] == 'down':
                    candidates.append(touch_press['release'] - now)
            if power_state is not None:
                if power_state['phase'] == 'waiting':
                    candidates.append(power_key_press['at'] - now)
                elif power_state['phase'] == 'down':
                    candidates.append(power_key_press['release'] - now)
            if (cover_state is not None and now < cover_switch['at']
                    and bool(secondary_gpio.input_bits[2] & COVER_GPIO_BIT) != bool(cover_switch['level'])):
                candidates.append(cover_switch['at'] - now)
            if key_state is not None:
                if key_state['phase'] == 'waiting':
                    candidates.append(key_press['at'] - now)
                elif key_state['phase'] == 'down':
                    candidates.append(key_press['release'] - now)
            if snapshot_state['pending']:
                candidates.append(snapshot_at - now)
            # Device deadlines already passed have been (or will be) handled; only future ones cap.
            if external_co is not None and getattr(external_co, 'irq_delay', None) is not None:
                drain = external_co.fifo_activity + external_co.irq_delay - now
                if drain > 0:
                    candidates.append(drain)
            if irq.mddi_host is not None and irq.mddi_host.completion_due is not None:
                if irq.mddi_host.completion_due > now:
                    candidates.append(irq.mddi_host.completion_due - now)
            skip = min(candidates)
            if pic.pending is not None or pic.active is not None or skip <= 0:
                halt_skip_state['refused'] += 1
            else:
                report['instructions'] += skip
                halt_skip_state['skips'] += 1
                halt_skip_state['skipped'] += skip
                halt_skip_state['largest'] = max(halt_skip_state['largest'], skip)
                halt_skip_state['last'] = dict(at=now, skip=skip)
        if qdsp and qdsp.boot_pending:
            try:
                qdsp.service_boot()
            except (UcError, ValueError) as error:
                report['stop'] = 'unsupported_qdsp_boot'
                report['qdsp_boot_error'] = dict(pc=address, error=str(error))
                engine.emu_stop()
                return True
        if mdsp and (mdsp.start_pending or mdsp.mailbox_pending or mdsp.sync_pending):
            try:
                mdsp.service_start()
                mdsp.service_mailbox()
                mdsp.service_sync()
                for queue in mdsp.search_requests:
                    search_state['due'].append((report['instructions'] + mdsp_search_done, queue))
                mdsp.search_requests.clear()
            except (UcError, ValueError) as error:
                report['stop'] = 'unsupported_mdsp_start'
                report['mdsp_start_error'] = dict(pc=address, error=str(error))
                engine.emu_stop()
                return True
        if nv_override and nv_override.service(engine, address):
            return True
        mddi_host = irq.mddi_host if irq else None
        if mddi_host and mddi_host.completion_due is not None:
            mddi_host.complete_due(report['instructions'])
        if mddi_host and (address == 0xF000816C or mddi_irq_any_boundary):
            pic = irq.single_pending
            bank, bit = pic_source_location(mddi_host.PIC_VECTOR)
            if (mddi_host.irq_pending() and pic.pending is None and pic.active is None
                    and irq.enable[bank] & (1 << bit) and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                pic.request(mddi_host.PIC_VECTOR)
            # Level request: held until the guest reads the source. The OKL4 IRQ stub returns at
            # once with I set when the thread's UTCB marks it non-preemptible; entry repeats later.
            if (pic.pending == mddi_host.PIC_VECTOR and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                mddi_host.irqs += 1
                event.update(instruction_count=report['instructions'], source='mddi_host',
                             controller_source_known=True, pic_source_hypothesis=mddi_host.PIC_VECTOR)
                mddi_irq_events.append(event)
                resume_exception = True
                engine.emu_stop()
                return True
        if ma_irq is not None:
            gpio_irq = irq.gpio_interrupt
            if external_co.irq_asserted() and not gpio_irq.pending[MA_GPIO_STATUS] & MA_GPIO_BIT:
                gpio_irq.raise_pending(MA_GPIO_STATUS, MA_GPIO_BIT)  # level: re-latched while asserted
                ma_irq_state['latched'] += 1
            pic = irq.single_pending
            bank, bit = pic_source_location(MA_GPIO_VECTOR)
            if gpio_irq.irq_pending() and pic.pending is None and pic.active is None and irq.enable[bank] & (1 << bit):
                pic.request(MA_GPIO_VECTOR)
            if (pic.pending == MA_GPIO_VECTOR and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                ma_irq_state['entries'] += 1
                event.update(instruction_count=report['instructions'], source='gpio_block0_ma',
                             controller_source_known=False, pic_source_hypothesis=MA_GPIO_VECTOR)
                mddi_irq_events.append(event)
                resume_exception = True
                engine.emu_stop()
                return True
        if power_state is not None:
            now = report['instructions']
            pmic = counter.ssbi_channels.pmic
            if power_state['phase'] == 'up' and power_key_press['at'] > power_state['released_at']:
                power_state['phase'] = 'waiting'  # read live
            if power_state['phase'] == 'waiting' and now >= power_key_press['at']:
                pmic.power_key(True)
                power_state.update(phase='down', pressed_at=now)
            elif power_state['phase'] == 'down' and now >= power_key_press['release']:
                pmic.power_key(False)
                power_state.update(phase='up', released_at=now)
            level = not pmic.irq_asserted()  # open-drain PMIC interrupt output, low = asserted
            gpio_trigger(PMIC_GPIO_BIT, level, power_state['level'], PMIC_GPIO_STATUS,
                         PMIC_TRIGGER_EDGE, PMIC_TRIGGER_POLARITY)
            power_state['level'] = level
            if group1_deliver(engine, now, 'gpio_group2_pmic', power_state):
                return True
        if cover_state is not None:
            now = report['instructions']
            bits = secondary_gpio.input_bits[2]
            if now >= cover_switch['at'] and bool(bits & COVER_GPIO_BIT) != bool(cover_switch['level']):
                secondary_gpio.input_bits[2] = bits ^ COVER_GPIO_BIT  # read live: the viewer flips it
                cover_state['changes'] += 1
                cover_state['changed_at'] = now
            level = bool(secondary_gpio.input_bits[2] & COVER_GPIO_BIT)
            gpio_trigger(COVER_GPIO_BIT, level, cover_state['level'], PMIC_GPIO_STATUS,
                         PMIC_TRIGGER_EDGE, PMIC_TRIGGER_POLARITY)
            cover_state['level'] = level
            if group1_deliver(engine, now, 'gpio_group2_cover', cover_state):
                return True
        if key_state is not None:
            now = report['instructions']
            if (key_state['phase'] == 'up' and key_press['at'] > key_state['released_at']):
                key_state['phase'] = 'waiting'  # read live, like touch_press
            if key_state['phase'] == 'waiting' and now >= key_press['at']:
                secondary_pic.__dict__['key_down'] = KEY_MATRIX[key_press['key']]
                key_state.update(phase='down', pressed_at=now, key=key_press['key'])
            elif key_state['phase'] == 'down' and now >= key_press['release']:
                secondary_pic.__dict__['key_down'] = None
                key_state.update(phase='up', released_at=now)
            rows = secondary_pic.bank6_value()
            for row, irq_bit in KEY_ROW_IRQ_BITS.items():
                level = bool(rows & row)
                gpio_trigger(irq_bit, level, key_state['levels'].get(irq_bit))
                key_state['levels'][irq_bit] = level
            if group1_deliver(engine, now, 'gpio_group1_key', key_state):
                return True
        if touch_state is not None:
            now = report['instructions']
            # touch_press is read live: a caller (the viewer) may move 'at' past the last
            # release to queue the next tap with new coordinates.
            if (touch_state['phase'] == 'up' and touch_press is not None
                    and touch_press['at'] > touch_state['released_at']):
                touch_state['phase'] = 'waiting'
            if touch_state['phase'] == 'waiting' and now >= touch_press['at']:
                tsc = irq.i2c_slaves.slaves[TSC_ADDRESS]
                tsc.press(*(touch_press[k] for k in ('x', 'y', 'z1', 'z2')))
                secondary_gpio.input_bits[3] &= ~TOUCH_PEN_BIT  # PENIRQ low: pen down
                touch_state.update(phase='down', pressed_at=now)
            elif touch_state['phase'] == 'down' and now >= touch_press['release']:
                irq.i2c_slaves.slaves[TSC_ADDRESS].release()
                secondary_gpio.input_bits[3] |= TOUCH_PEN_BIT
                touch_state.update(phase='up', released_at=now)
            elif touch_state['phase'] == 'down' and {'x2', 'path'} & set(touch_press):
                x, y = drag_position(touch_press, now)
                irq.i2c_slaves.slaves[TSC_ADDRESS].press(x, y, touch_press['z1'], touch_press['z2'])
            # HAL_gpioint_SetTrigger: +0x5D4 bit = edge (else level), +0x5C0 bit = high/rising.
            # After a press the driver hooks tsc_install_pen_isr on a high level (pen up),
            # which re-arms tsc_pen_isr_handler on a low level for the next press.
            level = bool(secondary_gpio.input_bits[3] & TOUCH_PEN_BIT)
            gpio_trigger(TOUCH_PEN_BIT, level, touch_state['level'])
            touch_state['level'] = level
            if group1_deliver(engine, now, 'gpio_group1_touch', touch_state):
                return True
        mdp = irq.mdp if irq else None
        if mdp and mdp.script_done_modeled and (mdp.irq_pending or irq.single_pending.pending == mdp.PIC_VECTOR):
            pic = irq.single_pending
            bank, bit = pic_source_location(mdp.PIC_VECTOR)
            if mdp.irq_pending and pic.pending is None and pic.active is None and irq.enable[bank] & (1 << bit):
                pic.request(mdp.PIC_VECTOR)
                mdp.irq_pending = False
            if (pic.pending == mdp.PIC_VECTOR and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                mdp.irqs += 1
                event.update(instruction_count=report['instructions'], source='mdp_script_done',
                             controller_source_known=True, pic_source_hypothesis=mdp.PIC_VECTOR)
                mddi_irq_events.append(event)
                resume_exception = True
                engine.emu_stop()
                return True
        if mdsp and mdsp.module_ack:
            pic = irq.single_pending
            bank, bit = pic_source_location(mdsp.PIC_VECTOR)
            if (mdsp.irq_pending and pic.pending is None and pic.active is None
                    and irq.enable[bank] & (1 << bit)):
                pic.request(mdsp.PIC_VECTOR)  # held like the timer request until the guest takes it
                mdsp.irq_pending = False
            if (pic.pending == mdsp.PIC_VECTOR and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                mdsp.irqs += 1
                event.update(instruction_count=report['instructions'], source='mdsp_module_ack',
                             controller_source_known=True, pic_source_hypothesis=mdsp.PIC_VECTOR)
                mddi_irq_events.append(event)
                resume_exception = True
                engine.emu_stop()
                return True
        if search_state['due'] and report['instructions'] >= search_state['due'][0][0]:
            _, queue = search_state['due'].pop(0)
            try:
                mdsp.complete_search(queue)
            except (UcError, ValueError) as error:
                report['stop'] = 'unsupported_mdsp_start'
                report['mdsp_start_error'] = dict(pc=address, error=str(error))
                engine.emu_stop()
                return True
            search_state['completed'] += 1
        if wcdma_stmr_events:
            if report['instructions'] >= stmr_event_state['next_check']:
                stmr_event_state['next_check'] = report['instructions'] + STMR_EVENT_CHECK
                now = clock_gate.stmr_clock()
                if stmr_event_state['cx8'] is not None:
                    clock_gate.stmr_event_step(stmr_event_state['cx8'], now)
                stmr_event_state['cx8'] = now
            status = clock_gate.stmr_event_status
            pic = irq.single_pending
            if any(status) and pic.pending is None and pic.active is None:
                for index, source in enumerate(stmr_event_sources):
                    bank, bit = pic_source_location(source)
                    if status[index] and irq.enable[bank] & (1 << bit):
                        pic.request(source)
                        stmr_event_state['requests'][index] += 1
                        break
            if (pic.pending in stmr_event_sources and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                enter_irq(engine)
                stmr_event_state['entries'][stmr_event_sources.index(pic.pending)] += 1
                if stmr_event_state['first_entry'] is None:
                    stmr_event_state['first_entry'] = report['instructions']
                resume_exception = True
                engine.emu_stop()
                return True
        if gstmr_frame_irq and report['instructions'] >= gstmr_irq_state['next_at']:
            pic = irq.single_pending
            bank, bit = pic_source_location(GSTMR_IRQ_SOURCE)
            if pic.pending is None and pic.active is None and irq.enable[bank] & (1 << bit):
                if report['instructions'] - gstmr_irq_state['next_at'] >= gstmr_frame_irq:
                    gstmr_irq_state['late_requests'] += 1
                pic.request(GSTMR_IRQ_SOURCE)
                gstmr_irq_state['requests'] += 1
                gstmr_irq_state['next_at'] = report['instructions'] + gstmr_frame_irq
        if gstmr_frame_irq:
            pic = irq.single_pending
            if (pic.pending == GSTMR_IRQ_SOURCE and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                gstmr_irq_state['entries'] += 1
                if gstmr_irq_state['first_entry'] is None:
                    gstmr_irq_state['first_entry'] = report['instructions']
                resume_exception = True
                engine.emu_stop()
                return True
        if timer_irq:
            pic = irq.single_pending
            if counter.timer_compare.due() and pic.pending is None and pic.active is None:
                pic.request(TIMER_IRQ_SOURCE)  # level request held until the guest reads the source
                counter.timer_compare.expire()
                timer_irq_state['requests'] += 1
            if (pic.pending == TIMER_IRQ_SOURCE and pic.active is None and pic.asserted()
                    and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80):
                event = enter_irq(engine)
                timer_irq_state['entries'] += 1
                if len(timer_irq_events) < 64:
                    event.update(instruction_count=report['instructions'], source='timer_compare',
                                 compare=counter.timer_compare.value)
                    timer_irq_events.append(event)
                resume_exception = True
                engine.emu_stop()
                return True
        if (probe_idle_irq and address == 0xF000816C and len(idle_irq_events) < probe_idle_irq_count
                and report['instructions'] >= next_idle_irq_at):
            if (probe_idle_irq_source is not None and probe_requests == len(idle_irq_events)
                    and irq.single_pending.pending is None and irq.single_pending.active is None):
                irq.single_pending.request(probe_idle_irq_source)
                probe_requests += 1
            deliver = probe_idle_irq_source is None or (irq.single_pending.active is None and irq.single_pending.asserted())
            if deliver and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80:
                kernel_snapshot('before_irq')
            event = enter_irq(engine) if deliver else None
            if event is not None:
                event.update(instruction_count=report['instructions'],
                             source='manual_idle_probe', controller_source_known=probe_idle_irq_source is not None,
                             pic_source_hypothesis=probe_idle_irq_source)
                idle_irq_events.append(event)
                next_idle_irq_at = report['instructions'] + (probe_idle_irq_spacing or 0)
                resume_exception = True
                engine.emu_stop()
                return True
        return False

    def address_checks(engine, address):
        """Per-address hooks once the instruction is counted; True when it stopped or redirected."""
        nonlocal resume_exception
        if address in function_returns:
            function_return_hits[address] = function_return_hits.get(address, 0) + 1
            lr = engine.reg_read(UC_ARM_REG_LR)
            engine.reg_write(UC_ARM_REG_R0, function_returns[address])
            engine.reg_write(UC_ARM_REG_PC, lr)  # Unicorn takes the Thumb state from bit 0 of PC
            live('function_return', pc=hex(address), value=function_returns[address], lr=hex(lr))
            resume_exception = True
            engine.emu_stop()
            return True
        if address in guarded_returns:
            value, code = guarded_returns[address]
            try:
                matches = guest_bytes(address, len(code)) == code
            except (UcError, ValueError):
                matches = False
            if matches:
                guarded_hits[address] = guarded_hits.get(address, 0) + 1
                lr = engine.reg_read(UC_ARM_REG_LR)
                engine.reg_write(UC_ARM_REG_R0, value)
                engine.reg_write(UC_ARM_REG_PC, lr)
                live('function_return', pc=hex(address), value=value, lr=hex(lr), guarded=True)
                resume_exception = True
                engine.emu_stop()
                return True
            guarded_mismatches[address] = guarded_mismatches.get(address, 0) + 1
        if address in watch_pcs:
            if observer is not None:
                observer('watch', dict(pc=address, instructions=report['instructions'],
                                      args=[engine.reg_read(UC_ARM_REG_R0+i) for i in range(4)],
                                      lr=engine.reg_read(UC_ARM_REG_LR), sp=engine.reg_read(UC_ARM_REG_SP),
                                      read=guest_bytes))
            hits = watch_hits[address] = watch_hits.get(address, 0) + 1
            if hits <= 16 or hits & (hits - 1) == 0:  # first 16, then powers of two
                arguments = [engine.reg_read(UC_ARM_REG_R0+i) for i in range(4)]
                live('pc', pc=hex(address), label=watch_pcs[address], hit=hits,
                     lr=hex(engine.reg_read(UC_ARM_REG_LR)), args=[hex(x) for x in arguments],
                     **{f'text{i}': text for i, text in enumerate(map(guest_text, arguments)) if text})
        if address in stop_at_pcs:
            report['stop'] = 'stop_at_pc'
            report['stop_at_pc'] = address
            live('stop_at_pc', pc=hex(address))
            engine.emu_stop()
            return True
        if diagnostics and address in USB_TRACE_SITES and firmware.sha256 == S0189128_SHA and len(usb_context_trace) < 32:
            usb_context_trace.append(usb_context_snapshot(engine, address, report['instructions'], guest_bytes))
        if diagnostics and address == MEMFILL_ENTRY and firmware.sha256 == S0189128_SHA:
            memory_fill_tail.append(memory_fill_snapshot(engine, report['instructions'], guest_bytes))
        if diagnostics and address == QDSP_READY_POLL and firmware.sha256 == S0189128_SHA and len(qdsp_ready_trace) < 32:
            qdsp_ready_trace.append(qdsp_ready_snapshot(engine, report['instructions'], guest_bytes, instruction_physical))
        if address == 0xF0008060 and probe_idle_irq_source == 28:
            kernel_snapshot('after_kernel_clock_update')
        if address in entries and address not in seen_entries:
            seen_entries.add(address)
            report['executed_entries'].append(dict(pc=address, instruction_count=report['instructions'],
                                                   mode=engine.reg_read(UC_ARM_REG_CPSR) & 31,
                                                   component=component_names.get(address)))
        if display_trace and address in display_trace.sites:
            display_trace.observe(engine, address, report['instructions'])
        if diagnostics and address in DIAGNOSTIC_SITES and len(report['guest_diagnostics']) < 128:
            diagnostic_snapshot(address)
        return False

    def periodic_tail(engine, address):
        if progress_every and report['instructions'] >= progress_next[0]:
            progress_next[0] = report['instructions'] + progress_every
            live('progress', pc=hex(address))
        if observer is not None and report['instructions'] >= observer_next[0]:
            observer_next[0] = report['instructions'] + observer_every
            host = irq.mddi_host if irq else None
            observer('tick', dict(instructions=report['instructions'], pc=address,
                                  lr=engine.reg_read(UC_ARM_REG_LR), cpsr=engine.reg_read(UC_ARM_REG_CPSR),
                                  video_packets=host.video_packets if host else (),
                                  video_packet_count=host.video_packet_count if host else 0,
                                  led_colours=led_matrix.colours() if led_matrix else None,
                                  read=guest_bytes))

    def instruction(engine, address, size, _):
        nonlocal last_instruction
        if address in idle_skip_pcs:
            irq.__dict__['halt_request'] = True
            halt_skip_state['idle_pc_requests'] = halt_skip_state.get('idle_pc_requests', 0) + 1
        if service(engine, address):
            return
        report['instructions'] += 1
        if address_checks(engine, address):
            return
        periodic_tail(engine, address)
        if report['instructions'] % trace_every:
            if time.monotonic() - started >= seconds:
                report['stop'] = 'time_budget'
                engine.emu_stop()
            return
        thumb = bool(engine.reg_read(UC_ARM_REG_CPSR) & 32)
        try:
            physical = instruction_physical(address)
            raw = bytes(engine.mem_read(physical, size))
        except (UcError, ValueError) as error:
            report['stop'] = 'observer_translation_error'
            report['observer_error'] = str(error)
            engine.emu_stop()
            return
        insn = decode_instruction(raw, address, thumb)
        last_instruction = insn
        item = dict(pc=address, physical=physical, bytes=raw.hex(), thumb=thumb,
                    instruction=(insn.mnemonic+' '+insn.op_str) if insn else 'unknown')
        trace.append(item)
        if insn and insn.mnemonic in ('b', 'b.w') and insn.op_str == f'#{address:#x}':
            report['stop'] = 'self_branch'
            engine.emu_stop()
            return
        if insn and insn.mnemonic in ('mcr', 'mrc', 'mcrr', 'mrrc'):
            if len(report['system_instructions']) < 100:
                report['system_instructions'].append(item)
        if time.monotonic() - started >= seconds:
            report['stop'] = 'time_budget'
            engine.emu_stop()


    def unmapped(engine, access, address, size, value, _):
        nonlocal last_instruction
        item = trace[-1] if trace else None
        if trace_every != 1 or fast:
            # The trace tail is sampled; describe the faulting instruction itself.
            pc = engine.reg_read(UC_ARM_REG_PC)
            thumb = bool(engine.reg_read(UC_ARM_REG_CPSR) & 32)
            try:
                physical = instruction_physical(pc)
                raw = bytes(engine.mem_read(physical, 2 if thumb else 4))
                last_instruction = decode_instruction(raw, pc, thumb)
                item = dict(pc=pc, physical=physical, bytes=raw.hex(), thumb=thumb,
                            instruction=(last_instruction.mnemonic+' '+last_instruction.op_str)
                            if last_instruction else 'unknown')
            except (UcError, ValueError):
                last_instruction = item = None
        report['stop'] = 'unmapped_memory'
        report['unmapped'] = dict(access=access, address=address, size=size,
                                  value=value, pc=engine.reg_read(UC_ARM_REG_PC),
                                  instruction=item)
        if last_instruction is not None and last_instruction.address == engine.reg_read(UC_ARM_REG_PC):
            try:
                report['unmapped']['virtual_operand_address'] = effective_address(engine, last_instruction)
            except ValueError:
                pass
        return False

    def fault_instruction(address):
        thumb = bool(uc.reg_read(UC_ARM_REG_CPSR) & 32)
        size = 2 if thumb else 4
        physical = instruction_physical(address)
        raw = bytes(uc.mem_read(physical, size))
        return decode_instruction(raw, address, thumb)

    def interrupt(engine, number, _):
        nonlocal resume_exception, last_instruction
        if mmio_trace is not None:
            mmio_trace.write(f"{report['instructions']} X {number} {engine.reg_read(UC_ARM_REG_PC):#010x}\n")
        report['stop'] = 'cpu_exception'
        report['exception'] = number
        light_svc = fast and exceptions and number == 2
        if not light_svc:  # fast mode: SVC needs no fault registers
            report['fault_registers'] = dict(status=cp(5), address=cp(6))
        if light_svc:
            # Fast mode: SVC entry without decode or register dump; the tail keeps where it came from.
            pc = engine.reg_read(UC_ARM_REG_PC)
            svc_tail.append(dict(pc=pc, instruction_pc=pc - (2 if engine.reg_read(UC_ARM_REG_CPSR) & 32 else 4),
                                 instruction_count=report['instructions']))
            event = enter_exception(engine, number)
            exception_counts[number] += 1
            exception_tail.append(event)
            if len(report['exceptions']) < 128:
                report['exceptions'].append(event)
            resume_exception = True
            report['stop'] = 'instruction_budget'
            return
        if exceptions:
            try:
                if trace_every != 1 or fast:
                    if number in (2, 4):
                        site = engine.reg_read(UC_ARM_REG_PC)
                        if number == 2:
                            site -= 2 if engine.reg_read(UC_ARM_REG_CPSR) & 32 else 4
                        last_instruction = fault_instruction(site)
                    else:
                        last_instruction = None
                if number == 2:
                    call = dict(pc=engine.reg_read(UC_ARM_REG_PC),
                                instruction_pc=last_instruction.address if last_instruction else None,
                                instruction_count=report['instructions'],
                                registers={f'r{i}': engine.reg_read(UC_ARM_REG_R0+i) for i in range(13)},
                                sp=engine.reg_read(UC_ARM_REG_SP), lr=engine.reg_read(UC_ARM_REG_LR))
                    rex_wait_snapshot(call)
                    svc_tail.append(call)
                event = enter_exception(engine, number, last_instruction)
                exception_counts[number] += 1
                exception_tail.append(event)
                if len(report['exceptions']) < 128:
                    report['exceptions'].append(event)
                resume_exception = True
                report['stop'] = 'instruction_budget'
            except (UcError, ValueError) as error:
                report['exception_adapter_error'] = str(error)
                try:
                    address = engine.reg_read(UC_ARM_REG_PC) if number == 3 else effective_address(engine, last_instruction)
                    location = (cp(2) & 0xFFFFC000) + (address >> 20)*4
                    desc = struct.unpack('<I', engine.mem_read(location, 4))[0]
                    report['unhandled_fault'] = dict(address=address, first_descriptor=desc,
                                                     descriptor_address=location, domain_access=cp(3))
                    if desc & 3 == 1:
                        loc2 = (desc & 0xFFFFFC00) + ((address >> 12) & 255)*4
                        report['unhandled_fault']['second_descriptor'] = struct.unpack('<I', engine.mem_read(loc2, 4))[0]
                except (UcError, ValueError, AttributeError):
                    pass
        engine.emu_stop()

    block_counts = {}
    service_due = [0]
    single_pending = irq.single_pending if irq else None

    def block(engine, address, size, _):
        """Fast mode: count the instructions of a translated block as it starts.

        Device, timer and IRQ checks run here every FAST_SERVICE instructions, and at every block
        while a PIC request waits for IRQs to be unmasked; an IRQ taken here writes PC, so the
        block does not run and is not counted."""
        pic = single_pending
        if ((report['instructions'] >= service_due[0]
             or (pic is not None and pic.pending is not None and pic.active is None
                 and not engine.reg_read(UC_ARM_REG_CPSR) & 0x80))
                and not (snapshot_state['pending'] and report['instructions'] >= snapshot_at)):
            service_due[0] = report['instructions'] + FAST_SERVICE
            if service(engine, address):
                return
        count = block_counts.get((address, size))
        if count is None:
            count = size // 4
            if engine.reg_read(UC_ARM_REG_CPSR) & 32:
                try:
                    raw = bytes(engine.mem_read(instruction_physical(address), size))
                    count, offset = 0, 0
                    while offset < size:
                        first = raw[offset] | raw[offset + 1] << 8 if offset + 1 < size else 0
                        offset += 4 if first >> 11 in (0b11101, 0b11110, 0b11111) else 2
                        count += 1
                except (UcError, ValueError):
                    count = size // 2
            block_counts[(address, size)] = count
        if trace_blocks:
            mmio_trace.write(f"{report['instructions']} B {address:#010x} {size} {count}\n")
        report['instructions'] += count

    def nand_copy(engine):
        """nand_copy_shortcut: one Python copy instead of a word-by-word MMIO memcpy loop."""
        dst, src, size = (engine.reg_read(UC_ARM_REG_R0 + i) for i in range(3))
        offset = src - NAND_BUFFER_VIRTUAL
        if (nand is None or nand.buffer is None or not 0 <= offset or offset + size > nand.BUFFER_SIZE
                or size <= 0):
            return False
        data = nand.buffer[offset:offset + size]
        while data:
            chunk = min(len(data), 0x400 - (dst & 0x3FF))
            engine.mem_write(instruction_physical(dst), data[:chunk])
            dst, data = dst + chunk, data[chunk:]
        nand_copy_state['copies'] += 1
        nand_copy_state['bytes'] += size
        engine.reg_write(UC_ARM_REG_PC, engine.reg_read(UC_ARM_REG_LR))  # LR bit 0 selects Thumb
        return True

    nand_copy_state = dict(copies=0, bytes=0)

    def point(engine, address, size, _):
        """Fast mode: checks bound to one address (function returns, watches, stops, idle loop)."""
        if nand_copy_shortcut and address == NAND_MEMCPY_VENEER and nand_copy(engine):
            return
        if address in idle_skip_pcs:
            irq.__dict__['halt_request'] = True
            halt_skip_state['idle_pc_requests'] = halt_skip_state.get('idle_pc_requests', 0) + 1
        if service(engine, address):
            return
        address_checks(engine, address)

    if fast_batch is not None and (not fast or fast_batch <= 0):
        raise ValueError('fast_batch needs fast mode and a positive batch size')
    if realtime and not fast:
        raise ValueError('realtime pacing needs fast mode')
    if nand_copy_shortcut and not fast:
        raise ValueError('nand_copy_shortcut needs fast mode')
    if fast and fast_batch is None:
        add_direct_block_hook(uc, block)
    if fast:
        points = set(function_returns) | set(guarded_returns) | set(watch_pcs) | set(stop_at_pcs) | {0xF000816C, 0xF0008060}
        points |= entries | idle_skip_pcs
        if nand_copy_shortcut:
            points.add(NAND_MEMCPY_VENEER)
        if nv_override:
            points |= {NV_READ_ITEM, NV_WRITE_ITEM}
        if diagnostics:
            points |= set(USB_TRACE_SITES) | {MEMFILL_ENTRY, QDSP_READY_POLL} | set(DIAGNOSTIC_SITES)
            if display_trace:
                points |= set(display_trace.sites)
        for site in sorted(points):
            uc.hook_add(UC_HOOK_CODE, point, begin=site, end=site)
    else:
        uc.hook_add(UC_HOOK_CODE, instruction)
    def undefined_trap():
        # Unicorn reports UDF as an error; take the architectural Undefined exception instead.
        pc = uc.reg_read(UC_ARM_REG_PC)
        thumb = bool(uc.reg_read(UC_ARM_REG_CPSR) & 32)
        try:
            raw = bytes(uc.mem_read(instruction_physical(pc), 2 if thumb else 4))
        except (UcError, ValueError):
            return False
        if not is_permanently_undefined(raw, thumb):
            return False
        event = enter_exception(uc, 1)
        event.update(instruction=raw.hex(), instruction_count=report['instructions'])
        exception_counts[1] += 1
        if len(undefined_events) < 64:
            undefined_events.append(event)
        return True

    uc.hook_add(UC_HOOK_MEM_INVALID, unmapped)
    uc.hook_add(UC_HOOK_INTR, interrupt)
    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
    def snapshot_memory():
        memory = []
        for begin, end, _ in uc.mem_regions():
            if any(start <= begin < start + size for start, size in mmio_ranges):
                continue
            memory.append((begin, end - begin + 1, bytes(uc.mem_read(begin, end - begin + 1))))
        return memory

    def snapshot_cells():
        return snapshots.closure_cells([instruction, unmapped, interrupt, *mmio_callbacks])

    begin = firmware.entry_physical
    if resume_from is not None:
        option_defaults = {name: snapshots.canonical(parameter.default)
                           for name, parameter in inspect.signature(probe).parameters.items()
                           if parameter.default is not inspect.Parameter.empty}
        saved = snapshots.load(resume_from, snapshot_fingerprint, resume_option_changes, option_defaults)
        for option in resume_option_changes:
            report['assumptions'].append(f'Resumed from a snapshot at {saved["instructions"]} instructions taken without the current value of {option}; its effect before that point is not replayed')
        live_regions = {(b, e - b + 1) for b, e, _ in uc.mem_regions()}
        for address, size, raw in saved['memory']:
            if (address, size) not in live_regions:
                raise ValueError(f'Snapshot region {address:#x}+{size:#x} is not mapped in this run')
            uc.mem_write(address, raw)
        # An allowed option change keeps the value given now; models built from it are not rebuilt.
        snapshots.restore_cells(snapshot_cells(), saved['cells'],
                                set(SNAPSHOT_RUN_LOCALS) | set(resume_option_changes))
        # Option values held inside device models were overwritten by the saved models.
        if 'adie_adc_codes' in resume_option_changes and adie_adc_codes is not None:
            counter.ssbi_channels.adie.adc_codes = dict(adie_adc_codes)
        if 'mddi_list_delay' in resume_option_changes and mddi_list_delay is not None:
            irq.mddi_host.set_list_delay(mddi_list_delay, lambda: report['instructions'])
        if mddi_short_list_delay is not None:
            irq.mddi_host.set_short_list_delay(mddi_short_list_delay)
        # The saved counter keeps its scale; a new one applies from the resume point on.
        if counter is not None and counter.instructions_per_tick != (counter_scale or 128):
            counter.set_scale(counter_scale or 128)
        if 'mdp_registers' in resume_option_changes and mdp_registers is not None and irq:
            irq.mdp.add_hypotheses(mdp_registers)
        if 'mdp_script_done' in resume_option_changes and mdp_script_done:
            irq.mdp.enable_script_done()
        if 'co_registers' in resume_option_changes and co_registers is not None and external_co:
            external_co.add_hypotheses(co_registers)
        if 'ma_registers' in resume_option_changes and ma_registers is not None and external_co:
            external_co.internal = {**dict(ma_registers), **(external_co.internal or {})}
        if 'ma_power_ready' in resume_option_changes and ma_power_ready:
            external_co.power_ready = True
        if 'ma_intermediate_registers' in resume_option_changes and ma_intermediate_registers is not None:
            external_co.intermediate = {**dict(ma_intermediate_registers), **(getattr(external_co, 'intermediate', None) or {})}
            external_co.intermediate_selected = None
            external_co.intermediate_log = getattr(external_co, 'intermediate_log', [])
        if touch_press is not None and secondary_pic.gpio_interrupt.pending is None:
            secondary_pic.gpio_interrupt.enable_pending()
        if ma_irq is not None:
            # Saved models predate or overwrite the IRQ model: switch it on again (flags kept).
            if getattr(external_co, 'irq_delay', None) is None or 'ma_irq' in resume_option_changes:
                external_co.enable_irq(ma_irq, lambda: report['instructions'])
            external_co.irq_clock = lambda: report['instructions']
            if irq.gpio_interrupt.pending is None or MA_GPIO_STATUS not in irq.gpio_interrupt.pending:
                irq.gpio_interrupt.enable_pending()
        # Snapshots carry these states as closure cells: a run saved without the option restores None.
        if power_key_press is not None and (power_state is None or 'power_key_press' in resume_option_changes):
            power_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, level=None)
        led_matrix = attach_led_matrix(irq)  # the restored GPIO model and its trace
        if cover_switch is not None and cover_state is None:
            cover_state = dict(changes=0, changed_at=None, irq_entries=0, level=None)
        if cover_switch is not None and secondary_pic.gpio_interrupt.pending is None:
            secondary_pic.gpio_interrupt.enable_pending()
        if key_press is not None and (key_state is None or 'key_press' in resume_option_changes):
            key_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, levels={})
        if power_key_press is not None:
            counter.ssbi_channels.pmic.enable_power_key()  # the restored PMIC object
            if secondary_pic.gpio_interrupt.pending is None:
                secondary_pic.gpio_interrupt.enable_pending()
        if key_press is not None:
            # The restored PIC/GPIO objects carry their own state: re-link the column latches.
            secondary_pic.__dict__['column_latches'] = secondary_gpio.latches
            if secondary_pic.gpio_interrupt.pending is None:
                secondary_pic.gpio_interrupt.enable_pending()
        if 'touch_press' in resume_option_changes and touch_press is not None:
            # A changed press starts over; the saved one (if any) has already been released.
            touch_state = dict(phase='waiting', pressed_at=None, released_at=None, irq_entries=0, level=None)
        if 'gpio_input_bits' in resume_option_changes and gpio_input_bits is not None:
            if irq:
                irq.gpio_input_bits = {b: v for b, v in gpio_input_bits.items() if b in irq.gpio_in_banks.values()}
            if secondary_gpio:
                secondary_gpio.input_bits = {b: v for b, v in gpio_input_bits.items() if b in secondary_gpio.banks}
            if secondary_pic:
                secondary_pic.gpio_bank6_input = gpio_input_bits.get(6)
        uc.context_restore(saved['context'])
        uc.ctl_flush_tb()  # nothing has run in this engine yet; drop any translation anyway
        if hasattr(uc, 'ctl_flush_tlb'):
            uc.ctl_flush_tlb()
        begin = uc.reg_read(UC_ARM_REG_PC) | (1 if uc.reg_read(UC_ARM_REG_CPSR) & 32 else 0)
        report['resumed_from'] = dict(path=str(resume_from), instructions=saved['instructions'])
        live('resume', path=str(resume_from))
        del saved
    pace_origin = (time.monotonic(), report['instructions'])
    pace_rate = (counter_scale or 128) * 32768  # instructions per guest second (slow counter)

    def pace():
        """Realtime: sleep while guest time (instructions on the slow-counter time base) is ahead of wall time."""
        ahead = (report['instructions'] - pace_origin[1]) / pace_rate - (time.monotonic() - pace_origin[0])
        if ahead > 0.01:
            time.sleep(min(ahead, 0.1))
            pacing['slept'] += min(ahead, 0.1)
        elif ahead < -0.5:
            pacing['behind'] = max(pacing['behind'], -ahead)

    pacing = dict(slept=0.0, behind=0.0)
    try:
        while report['instructions'] < limit:
            if time.monotonic() - started >= seconds:
                report['stop'] = 'time_budget'
                break
            resume_exception = False
            if fast:
                pc = uc.reg_read(UC_ARM_REG_PC)
                if not service(uc, pc):
                    periodic_tail(uc, pc)
                    batch = min(fast_batch or FAST_BATCH, limit - report['instructions'])
                    if snapshot_state['pending']:
                        batch = max(1, min(batch, snapshot_at - report['instructions']))
                    if batch <= 0:
                        # A halt skip in service reached the limit: count=0 would mean "no limit".
                        continue
                    if trace_blocks:
                        mmio_trace.write(f"{report['instructions']} S {begin:#010x} {batch}\n")
                    try:
                        uc.emu_start(begin, 0xFFFFFFFF, count=batch)
                    except UcError as error:
                        if not (exceptions and error.errno == UC_ERR_INSN_INVALID and undefined_trap()):
                            raise
                        resume_exception = True
                    if fast_batch is not None:
                        # No block hook: Unicorn counts the batch; one cut short still counts whole.
                        report['instructions'] += batch
                        if report['stop'] == 'instruction_budget' and report['instructions'] < limit:
                            resume_exception = True
                    if realtime:
                        pace()
                    if not resume_exception and report['stop'] == 'instruction_budget':
                        resume_exception = True  # batch finished; next round of checks
            else:
                try:
                    uc.emu_start(begin, 0xFFFFFFFF, count=limit-report['instructions'])
                except UcError as error:
                    if not (exceptions and error.errno == UC_ERR_INSN_INVALID and undefined_trap()):
                        raise
                    resume_exception = True
            if not resume_exception:
                break
            if snapshot_state['take']:
                snapshot_state['take'] = False
                path = snapshot_state.pop('request_path', None) or snapshot_path
                snapshots.save(path, fingerprint=snapshot_fingerprint,
                               instructions=report['instructions'], context=uc.context_save(),
                               memory=snapshot_memory(),
                               cells_blob=snapshots.dump_cells(snapshot_cells(), SNAPSHOT_RUN_LOCALS,
                                                               (Firmware,)))
                report['snapshot_saved'] = dict(path=str(path), instructions=report['instructions'])
                live('snapshot', path=str(path))
            begin = uc.reg_read(UC_ARM_REG_PC) | (1 if uc.reg_read(UC_ARM_REG_CPSR) & 32 else 0)
    except UcError as error:
        report['backend_error'] = str(error)
        if report['stop'] == 'instruction_budget':
            report['stop'] = 'backend_error'
    if fast_batch is not None:
        report['assumptions'].append(f'Fast batch mode: no block hook; Unicorn runs batches of {fast_batch} instructions counted whole (a batch cut short by a hook or IRQ entry still counts whole); device, timer and IRQ checks run between batches and at hooked addresses, so IRQ latency is up to one batch and device clocks read inside a batch see its start time')
    if nand_copy_shortcut:
        report['assumptions'].append(f'NAND copy shortcut (tooling, not a model): a call to the __rt_memcpy veneer {NAND_MEMCPY_VENEER:#x} whose source lies in the NAND controller buffer (0xF9C00000..+0x20F) after a modeled sector read is done in one step and returns to LR; same bytes, but the copy loop and its MMIO reads are not executed or counted')
        report['nand_copy_shortcut'] = nand_copy_state
    if realtime:
        report['assumptions'].append('Realtime pacing (tooling): the run sleeps whenever guest time on the slow-counter time base is ahead of wall time; the guest sees no difference')
        report['pacing'] = dict(pacing, guest_seconds=(report['instructions'] - pace_origin[1]) / pace_rate,
                                wall_seconds=time.monotonic() - pace_origin[0])
    if fast:
        report['assumptions'].append(f'Fast mode: no per-instruction hook; instructions counted per translated block (a block cut short still counts whole); device, timer and IRQ checks run at block boundaries every {FAST_SERVICE} instructions, at every block while a PIC request waits for unmasked IRQs, and at hooked addresses, so IRQs are taken at block boundaries; no instruction trace, self-branch or system-instruction log; SVC entries keep no registers, fault registers or rex_wait task details')
    if display_trace:
        report['display_trace'] = display_trace.summary()
    report['elapsed_seconds'] = time.monotonic() - started
    if mmio_trace is not None:
        mmio_trace.close()
    if mddi_registers is not None:
        report['mddi_irq_events'] = mddi_irq_events
    if mdp_registers is not None:
        report['assumptions'].append('Unverified initial MDP register words ' + (', '.join(f'+{o:#x}={v:#x}' for o, v in sorted(mdp_registers.items())) or 'none') + '; byte-granular readback of guest writes; no MDP scripts, DMA, status or IRQ')
    if nand_pdl_payloads:
        report['assumptions'].append('PDL sections backed at directory NAND addresses after checking converted partition bounds; CONFIG excluded; section main bytes used verbatim, all OOB assumed erased; original EFS and factory data remain absent.')
    if nand_mibib_from_pdl:
        report['assumptions'].append('Synthetic MIBIB from PDL via original firmware converter; not a NAND dump. Copies in blocks 0/1 with ages 1/2; user table page 9 verified by original reader; page padding assumed; all blocks good; unbacked NAND initially erased; no original EFS contents or ECC. Programming/erase persist in memory only; unwritten spare bytes assumed erased; mutations complete immediately without hardware errors.')
    if nand_erased:
        report['assumptions'].append('Unverified NAND contents: whole array erased; word-read command 2 returns 0xFFFF with status 0 (no MIBIB, no EFS)')
    if nand_registers is not None:
        report['assumptions'].append('Unverified initial NAND controller words ' + (', '.join(f'+{o:#x}={v:#x}' for o, v in sorted(nand_registers.items())) or 'none') + ' at 0x60000000; non-zero commands complete immediately and raise status bit 1; optional explicit array reconstruction, no ECC')
    if nand_select_word is not None:
        report['assumptions'].append(f'Unverified initial NAND select word {nand_select_word:#x} at 0x80000380; rising bit 3 raises NAND status bit 1 (inferred from flash_nand_msm_init self-check)')
    if nand_controller:
        report['assumptions'].append('NAND model: group-3 status 0x80000488 bits 0..2 start idle and clear on write-one to 0x80000414')
    if timer_irq:
        if not (early_irq and slow_counter):
            raise ValueError('Timer IRQ model requires --early-irq and --slow-counter')
        report['assumptions'].append('AMSS compare timer: when the free-running counter 0x80005408 reaches the last value written to 0x800054C4, PIC source 27 is requested once per write and taken at the next instruction boundary with IRQs unmasked and the source enabled; counter rate (instructions per tick) is not calibrated')
    if clock_reset_c_word is not None:
        report['assumptions'].append(f'Unverified initial reset word 0x8000000C = {clock_reset_c_word:#x}; written value reads back; no reset effects')
    if mdsp_clocks_off is not None:
        report['assumptions'].append(f'Unverified MDSP clocks-off bit 14 = {mdsp_clocks_off} in 0x9000509C (rflib_msm_mdsp_clocks_running); other bits read as zero')
    if qdsp_boot_handshake:
        report['assumptions'].append('Experimental abstract QDSP boot completion: after reset/config/release, verified image 0 and shared word 0x7020402C, request 0xFFFF changes to 0 immediately; no DSP instructions, module commands or DSP interrupts executed')
        report['assumptions'].append('ARM-side control writes 0x80000A38/0x80000A3C from verified helper 0x00C030C4 are logged only; no readback or hardware effects modeled; register identity unknown')
    if mdsp_control:
        report['assumptions'].append('mDSP control word 0x91C00000: only word writes 3 (hold for download) and 2 (start) to +0 accepted and logged; meaning inferred from mdsp_fw_ctrl_func; DSP not executed; banks 0x91000000.. must be RAM')
    if mdsp_mailbox_ack:
        report['assumptions'].append('Experimental abstract mDSP mailbox: word writes to 0x91C00008 with low half zero are logged as ARM-to-DSP interrupts; with bit 31 set the DSP takes the command at once and mailbox flag 0x912000B4 (1 module start, 4 clocks-off, 5 clocks-on request) becomes 0; no DSP results or DSP-to-ARM interrupts')
    if adie_adc_codes is not None:
        report['assumptions'].append('Unverified ADIE ADC 8-bit codes per PMIC AMUX channel: ' + ', '.join(f'ch{c}={v:#x}' for c, v in sorted(adie_adc_codes.items())) + '; conversion done at once (0x54 bit 0); analog inputs not modeled')
    if nv_override:
        report['assumptions'].append('NV items from a real-phone dump (S0189123, DIAG NV_READ, index 0 only): nvio_read_item 0x593DA4 returns the dump value or not-active without running; item numbers assumed equal to S0189128; items the firmware writes fall back to its own EFS')
    for entry, value in function_returns.items():
        report['assumptions'].append(f'UI fast-path shortcut (not a model): function at {entry:#x} is skipped and returns {value:#x} to its caller')
    if function_returns:
        report['function_returns'] = {hex(entry): function_return_hits.get(entry, 0) for entry in function_returns}
    for entry, (value, code) in guarded_returns.items():
        report['assumptions'].append(f'UI fast-path shortcut (not a model): function at {entry:#x} is skipped and returns {value:#x} while the code there starts with {code.hex()}')
    if guarded_returns:
        report['function_returns_guarded'] = {hex(entry): dict(hits=guarded_hits.get(entry, 0), mismatches=guarded_mismatches.get(entry, 0))
                                              for entry in guarded_returns}
    if mdsp_sync_status_ok:
        report['assumptions'].append('Experimental mDSP sync status: on completion the DSP writes 0 (accepted; srch_hpq_cmd_post_cb resends otherwise) to the command halfword [[0x059859BC]+0x460]; real status codes unknown')
    if mdsp_search_done is not None:
        report['assumptions'].append(f'Experimental mDSP search completion: a completed sync command with code 1..5 (mdsp_sync_send_srch_cmd) and queue parameter 1/2 is finished {mdsp_search_done} instructions later by WCDMA L1 event 1 (srch_lpq_isr, flag [[0x059859BC]+0x114]) or 2 (srch_hpq_isr, +0x110) and PIC vector 15; no search is performed and DSP result memory is left as is (zero RAM reads as no peaks); code 1..5 is assumed to be a search command')
    if halt_skip is not None:
        report['assumptions'].append(f'Halt skip: a store of 1 to 0x80000204 (clk_regime_uP_sleep) is taken as halt-until-interrupt; when no PIC request is pending or active, the instruction clock jumps to the nearest of: slow-counter timer match, GSTMR frame request, touch press/release, snapshot point, MA FIFO drain, MDDI list completion, end of budget, at most {halt_skip} instructions; other instruction-timed models (MDDI lists, MA FIFO, etc.) see the same jump and fire at the next check')
        report['halt_skip'] = dict(halt_skip_state, limit=halt_skip)
        if idle_skip_pcs:
            report['assumptions'].append(f'Idle skip: reaching {", ".join(hex(a) for a in sorted(idle_skip_pcs))} counts as a halt for --halt-skip (an idle loop with no pending IRQ: only an interrupt can change what runs next); the loop itself is not shortened')
    if counter_scale is not None:
        report['assumptions'].append(f'Slow counter time base: {counter_scale} instructions per 32 kHz tick (default 128, about 4 MIPS); this sets guest CPU speed against guest timers (sleep, backlight and hold timeouts, rex timers); after a resume with a changed scale the count continues from its saved value')
    if mddi_short_list_delay is not None:
        report['assumptions'].append(f'MDDI forward link lists without a video packet complete {mddi_short_list_delay} instructions after PRI_PTR is written (video lists keep the --mddi-list-delay time)')
    if mddi_list_delay is not None:
        report['assumptions'].append(f'MDDI forward link list completes {mddi_list_delay} instructions after PRI_PTR is written (INT bit 0x8000 set then); starting a nonzero PRI_PTR clears the previous done bit, preserving other INT bits; transfer time otherwise unmodeled')
    if mddi_irq_any_boundary:
        report['assumptions'].append('MDDI host IRQ (PIC vector 40) is delivered at any instruction boundary with CPU IRQs unmasked and the PIC free, not only at the idle point 0xF000816C')
    if ma_irq is not None:
        report['assumptions'].append(f'Experimental Yamaha MA interrupt: intermediate index 0 / 0x10 read interrupt flags and written bits clear them; flag 0x80 (delayed FIFO) is set {ma_irq} instructions after the last data-port write; while flags & enables (0x11 / 0x12) are non-zero, GPIO 38 (primary group 1 status 0x800005E0 bit 6) latches and requests PIC vector 42 (by analogy with tramp 0x3D -> vector 43). once the FIFO drains, a delayed-packet write to register 0x1D9 (end marker 0x7F) raises SoftInt3 (flag 0x800, data in index 0x16) and a write of 1 to register 0x1E0 clears the sequencer-running bit 0 of index 0x26. Other software interrupts, sequencer timing and audio are not modeled')
        report['ma_irq'] = dict(ma_irq_state, delay=ma_irq)
    if ma_intermediate_registers is not None:
        report['assumptions'].append('Unverified Yamaha MA intermediate registers (status port index, data via +2, written values read back): ' + ', '.join(f'{a:#x}={v:#x}' for a, v in sorted(ma_intermediate_registers.items())))
    if ma_power_ready:
        report['assumptions'].append('Yamaha MA power-ready status: Co 0x80 reads are derived from Co 0x66 (bit 0 = Vref on, 0x66 bit 0 clear; bit 1 = amp on, 0x66 bit 4 clear; bit 2 = amp off, 0x66 bit 4 set), inferred from machdep_PmEx_A_Vref/A_Hp polls; settling time and other bits unmodeled')
    if touch_press is not None:
        report['assumptions'].append(f'Experimental touch: from {touch_press["at"]} to {touch_press["release"]} instructions GPIO 65 (bank 3 bit 10, PENIRQ) reads low and TSC2007 conversions return X={touch_press["x"]}, Y={touch_press["y"]}{f' moving in a straight line to X={touch_press["x2"]}, Y={touch_press["y2"]} by the release' if 'x2' in touch_press else ''}{f' moving along a {len(touch_press["path"])}-point polyline (equal time per segment) to X={touch_press["path"][-1][0]}, Y={touch_press["path"][-1][1]} by the release' if 'path' in touch_press else ''}, Z1={touch_press["z1"]}, Z2={touch_press["z2"]} (other commands keep the seed); the GPIO group 3 status 0x840005E8 bit 0x400 follows the pin and the guest trigger setting (0x840005D4 bit set = edge, 0x840005C0 bit set = high/rising; a level re-latches after a clear write to 0x84000598, an edge latches on the matching transition) and, enabled in 0x840005AC, requests PIC vector 43 (tramp 0x3D -> HAL 0x3A) as a level request. Trigger type, debounce and conversion timing are not modeled')
        report['touch_press'] = dict(touch_state)
    if led_matrix is not None:
        report['led_matrix'] = led_matrix.state()
    if cover_switch is not None:
        report['assumptions'].append(f'Experimental camera cover (hold) switch: from {cover_switch["at"]} instructions GPIO 41 (secondary bank 2 IN 0x84004440 bit 0x4, read by sys_hs_SenseNormalSlide) is at level {cover_switch["level"]}; a change latches secondary group 2 status 0x840005E4 bit 0x4 with the guest trigger setting and requests PIC vector 43. Which level means open is not established')
        report['cover_switch'] = dict(cover_state)
    if power_key_press is not None:
        report['assumptions'].append(f'Experimental power key: from {power_key_press["at"]} to {power_key_press["release"]} instructions PMIC real-time register 0x41 bit 0x08 is set; the press and the release latch bits 0x08 / 0x04 of PMIC status 0x33 (write 1 to clear), master status 0x30 bit 0x08 follows status & ~mask 0x3A, and that level pulls GPIO 40 low (secondary group 2: status 0x840005E4 bit 0x2, trigger 0x840005D0 / 0x840005BC as the guest set them) and requests PIC vector 43 like the touch pin. Debounce and the other PMIC interrupts are not modeled')
        report['power_key_press'] = dict(power_state)
    if key_press is not None:
        row, column = KEY_MATRIX[key_press['key']]
        report['assumptions'].append(f'Experimental side key {key_press["key"]:#x}: from {key_press["at"]} to {key_press["release"]} instructions bank 6 IN 0x84000588 bit {row:#x} reads low while bank 2 column bit {column:#x} is an output (OE 0x84004400) driving 0 (OUT 0x84004408), as sys_hs_SenseMatrixKey scans it; rows GPIO 62/63 latch bits 0x80/0x100 of group 3 status 0x840005E8 with the guest trigger setting and request PIC vector 43 like the touch pin. Layout from table 0x03272A12, key names and debounce not modeled')
        report['key_press'] = dict(key_state)
    if mdp_script_done:
        report['assumptions'].append('Experimental MDP script completion: writing 1 to 0x80000E04 (script at +0x08) sets status bit 1 of +0x24 at once and, with that bit enabled in +0x20, requests PIC vector 35 (tramp 0x99 -> HAL 0x8E); writes to +0x28 clear status bits. The script itself (DMA, MDDI output) is not executed')
    if rf_tx_status is not None:
        report['assumptions'].append(f'Unverified RF TX status word 0x90001470 = {rf_tx_status:#x} (rfagc_is_tx_on uses bit 0); read-only, writes unsupported')
    if wcdma_stmr_events:
        report['assumptions'].append('Experimental WCDMA STMR events: for each line (int0/1/2, enable words 0x900048B0/B4/B8 bits 0..15) an enabled event whose firing word (0x8C0..0x93C per the firmware tables, bits 8..15 x 256 chips) is passed by the running chip x 8 count sets its status bit in 0x90004890/894/898 once per frame; writes to 0x900048A0/A4/A8 clear those bits; a non-zero status requests PIC source 1/2/3 when the PIC is free and the source enabled, entered when CPU IRQs are unmasked. Frame and counter-source fields (0x1F000000 / 0xFF0000 of the enable words) are ignored: every event follows the frame reference count')
    if mdsp_sync_done:
        report['assumptions'].append('Experimental mDSP sync-command completion: after each store of 1 to 0x91C00004 (mdsp_sync_deliver_dsp_cmd) the DSP sets WCDMA L1 event-0 halfword [[0x059859BC]+0x10C] (DSP virtual, minus 0x6AD00000) to 1 and raises PIC vector 15, so mdsp_services_isr -> mdsp_wcdma_l1_event_isr_handler -> mdsp_sync_cmd_done_isr runs; command status halfword [[0x059859BC]+0x460] left as the ARM wrote it; no DSP command is executed and its results are not produced')
    if mdsp_module_ack:
        report['assumptions'].append('Experimental mDSP module enable: after a mailbox command with flag 1 the DSP copies the mask 0x9140035C to 0x91400384 and raises PIC vector 15 (tramp 0x29 -> HAL 0x28), requested when the PIC is free and the vector enabled, entered when CPU IRQs are unmasked; no DSP code runs')
    if wcdma_dl_latches is not None:
        report['assumptions'].append(f'WCDMA downlink init words (scout-found: 0x9000100C..1050 except 103C/1040, 0x9000192C, 0x90002924..295C, 0x900030B4..30BC, 0x90004894, 0x900048A4, 0x90004970, 0x90004D00..4D2C) are plain latches, {wcdma_dl_latches:#x} before any write (so STMR int1 status 0x90004894 reads as that value); no searcher, demodulator or equalizer behaviour')
    if wcdma_stmr_running:
        report['assumptions'].append('Experimental WCDMA STMR latch: a store of 1 to 0x90004824 captures the chip x 8 position in the 10 ms frame (307200 per frame) from the instruction count at the slow-counter rate (128 instructions per 32.768 kHz tick); 0x90004830 and 0x9000482C return it; value/command stores 0x90004820 / 0x90004808=4 are logged without adjusting it; 0x9000480C reads the live chip position (cx8 / 8, upper bits 0); frame/slot counters, events and interrupts not modeled')
    if gstmr_running:
        report['assumptions'].append('Experimental running GSTMR: status 0x90006000 counts quarter symbols 0..4999 linearly from the last frame-tick request (held at 4999 if the next tick is late) and bit 18 is the frame-number parity; gstmr_init/terminal-count writes do not move it; gstmr_delay_interrupt words 0x180000 | qsym << 4 are accepted and logged without shifting the tick')
    if gstmr_frame_irq:
        report['assumptions'].append(f'Experimental GSM frame tick: every {gstmr_frame_irq} instructions (60/13 ms is about 19361 at 128 instructions per 32.768 kHz tick) PIC source 19 (gstmr_isr) is requested when enabled and the PIC is free; the GSTMR count does not advance with it')
    if adie_registers is not None:
        report['assumptions'].append('Unverified ADIE register values before any guest write: ' + ', '.join(f'{a:#04x}={v:#04x}' for a, v in sorted(adie_registers.items())))
    if sbi_hw_request:
        report['assumptions'].append('SBI HW request enable words 0x9000550C/54C and 0x80004604/644 (controllers 0, 1) accept the RAM-shadow stores of HAL_sbi_HwRequestEnable; never read back; request effects not modeled')
    if rf_rxfe_latches is not None:
        report['assumptions'].append(f'RX front-end words 0x90000400..4E0, 0x90000600..6E0, 0x90001418..424, 0x90001438..46C, 0x90002954/958, 0x90005608 are plain latches (read returns the last write, {rf_rxfe_latches:#x} before any write); RF effects not modeled')
    if rf_lna_writes:
        report['assumptions'].append('RX front end 0x90001404/408/40C/410/414/474: only the constant stores of rflib_msm_init_lna_and_mixer_range, rfagc_init_lna_ctl and rfagc_init_agc_ctl_for_gtow are accepted and logged; three reads whose value the code discards return 0; LNA/mixer effects not modeled')
    if pic_raw_status:
        report['assumptions'].append('PIC bank 0 status 0x80000474 is derived from the model: only the source the emulator itself requested shows as set; every other interrupt line is assumed idle')
    if gstmr_count_word is not None:
        report['assumptions'].append(f'Unverified GSTMR status 0x90006000 reads constant {gstmr_count_word:#x} (bits 4..17 quarter symbols, bit 18 odd/even frame); the GSM timer does not run and raises no frame interrupts')
    if mdsp_wcdma_ready is not None:
        report['assumptions'].append(f'Experimental mDSP WCDMA ready: when the DSP acknowledges a module mask with bit 0x40 it also sets halfword 0x91000BBC (polled by l1m_init_mdsp_and_rf) to {mdsp_wcdma_ready:#x}; the real value and its timing are unknown')
    if mdsp_gsm_ready is not None:
        report['assumptions'].append(f'Experimental mDSP GSM ready: when the DSP acknowledges a module mask with bit 0x20 it also sets halfword 0x912033F8 (polled by gl1_hw_mdsp_init) to {mdsp_gsm_ready:#x}; the real value and its timing are unknown')
    if mdsp_start_ack is not None:
        report['assumptions'].append(f'Experimental abstract mDSP start: after control 3 then 2, halfword 0x91200024 becomes {mdsp_start_ack:#x} immediately (firmware only tests non-zero); no DSP instructions, mailbox or interrupts')
    if qdsp_control:
        report['assumptions'].append('QDSP control window 0x70C00000: only word writes to +0/+0x10 accepted and logged; meaning unverified; DSP not executed')
    if i2c_tsc2007_result is not None:
        report['assumptions'].append(f'Experimental TSC2007 touch controller at I2C 0x48: RD_BUF_FULL while its read is open, every conversion returns {i2c_tsc2007_result:#05x} (0 = pen up); no NACK, timing or pen IRQ')
    if i2c_status_word is not None:
        report['assumptions'].append(f'Unverified constant I2C master STATUS word {i2c_status_word:#06x} at 0x80000A4C (layout inferred from Qualcomm i2c-msm: bit 1 RD_BUF_FULL, bits 2-7 errors); no data or transfers modeled')
    if flash_type_bit0 is not None:
        report['assumptions'].append(f'Unverified flash device type bit 0 = {flash_type_bit0} in 0x80000274 (1 selects the NAND probe in flash_open); representative value, other bits unknown, only at PC 0x219D78')
    if mdp_debug_bus is not None:
        report['assumptions'].append('Unverified MDP debug bus values ' + (', '.join(f'{i:#x}={v:#x}' for i, v in sorted(mdp_debug_bus.items())) or 'none') + ' returned at +0x40 for the index selected at +0x00')
    if gpio_input_bits is not None:
        report['assumptions'].append('Unverified external GPIO input levels ' + ', '.join(f'bank {b}={v:#x}' for b, v in sorted(gpio_input_bits.items())) + ' for bits with OE clear; output bits read back from the OUT latch; no I2C slave modeled, so a low SDA reads as ACK')
    if mddi_client_registers is not None:
        report['assumptions'].append('Unverified MDDI client register values ' + (', '.join(f'{a:#x}={v:#x}' for a, v in sorted(mddi_client_registers.items())) or 'none') + '; one register-access response (rw 0xC001, zero CRCs) per read request written to the REV_PTR ring on SEND_REV_ENCAP, REV_PKT_CNT set, INT 0x4 raised')
    report['idle_irq_probe'] = dict(enabled=probe_idle_irq, events=idle_irq_events,
                                     automatic_timer_irqs=False, pic_pending_modeled=probe_idle_irq_source is not None,
                                     requested_count=probe_idle_irq_count, spacing_instructions=probe_idle_irq_spacing)
    report['exception_counts'] = dict(exception_counts)
    report['exception_tail'] = list(exception_tail)
    report['svc_tail'] = list(svc_tail)
    if probe_idle_irq:
        kernel_snapshot('stop')
        report['kernel_scheduler_trace'] = dict(samples=kernel_samples, dropped_samples=kernel_samples_dropped, observation_only=True,
                                               time_units_verified=False)
    if irq:
        report['interrupt_device'] = irq.state()
        if irq.single_pending.empty_stack_reads:
            report['assumptions'].append('Single-source PIC stack modeled empty (zero) only after its acknowledged request was retired by next-vector read; guarded AMSS dispatcher check, nested hardware stack encoding unknown')
        if irq.single_pending.diagnostic_reads:
            report['assumptions'].append('Zero representatives for unknown PIC InStack/InService diagnostic words 0x800004A8/4A4 only at guarded HAL getter PCs and tramp trace-buffer callers; stored as diagnostic data, hardware values remain unknown')
        if irq.pause_writes:
            report['assumptions'].append('Hardware clock-pause requests recorded; CPU stall and elapsed hardware time not modeled')
    if secondary_gpio:
        report['secondary_gpio'] = secondary_gpio.state()
    if secondary_pic:
        report['secondary_pic'] = secondary_pic.state()
    if auxiliary_clock:
        report['auxiliary_clock_init'] = auxiliary_clock.state()
        if auxiliary_clock.clear_read:
            report['assumptions'].append('Zero representative for auxiliary clock read at verified S0189128 PC 0x56C72A; following clear store and branch do not depend on the loaded word; hardware read value remains unknown')
        if auxiliary_clock.clear_written:
            report['assumptions'].append('Auxiliary clock control word 0x90005000 retains guest writes after the verified clear; hardware side effects and independent status bits not modeled')
        if auxiliary_clock.pulse_reads:
            report['assumptions'].append('Zero representatives for discarded clock pulse reads at verified S0189128 PCs 0x56DD56/0x56DD68; records command pair 1,0 at 0x9000500C; physical reset effects not modeled')
    if rxfe:
        report['rxfe'] = rxfe.state()
    if dl_latches:
        report['wcdma_dl_latches'] = dl_latches.state()
    if sbi_hwreq:
        report['sbi_hw_request'] = sbi_hwreq.state()
    if cgc_banks:
        report['cgc_banks'] = {hex(d.base): d.state() for d in cgc_banks}
        report['assumptions'].append(f'Unverified initial CGC words {cgc_initial_word:#x} shared by eight observed registers; gate effects not modeled')
        if rf_pdm_control_word is not None:
            report['assumptions'].append(f'Experimental RF AGC PDM block: control word 0x90001400 seed {rf_pdm_control_word:#x} (clear-only writes), full writes 0x90001428/142C/1434 and 0x90005868/586C recorded; PDM output not modeled')
    if dmov_bus:
        report['dmov_bus_control'] = dmov_bus.state()
        if dmov_bus.ci_reads:
            report['assumptions'].append('Zero representative for discarded DMOV CI read at verified S0189128 PC 0x1E41B98; original code returns constant 1; hardware programming acceptance and access-control effects not modeled')
        if dmov_bus.channel_probe_status_reads:
            report['assumptions'].append('Zero representatives only for verified S0189128 dmov_chan_config discarded STATUS read and fixed eight discarded RSLT FIFO reads at PCs 0x14EAD7E/0x14EAD84; actual status, FIFO contents and read side effects remain unknown')
    if memory_refresh:
        report['memory_refresh'] = memory_refresh.state()
        if memory_refresh.writes:
            report['assumptions'].append('MPMC refresh programming recorded; physical DRAM intervals and retention not modeled')
    if clock_gate:
        report['clock_gate_init'] = clock_gate.state()
        if clock_gate.reads:
            report['assumptions'].append('Zero representative for discarded 0x90004D08 read at verified S0189128 PC 0x180F29A; hardware gate effects not modeled')
    if external_co:
        report['external_co_ports'] = external_co.state()
        if co_registers is not None:
            report['assumptions'].append('Unverified initial external Co bytes ' + ', '.join(f'{a:#x}={v:#x}' for a, v in sorted(co_registers.items())) + '; only explicitly seeded or guest-written registers readable; written bytes read back without physical effects')
        if co_host_status:
            report['assumptions'].append('Experimental Yamaha MA host status at 0x38000000: reads 0x03 (both FIFOs empty, never busy), bit 6 set after a read packet (status 3, 7-bit address chunks, 0x80); FIFOs, sequencer and timing not modeled')
        if ma_registers is not None:
            report['assumptions'].append('Unverified MA internal register bytes for packet reads: ' + ', '.join(f'{a:#x}={v:#x}' for a, v in sorted(ma_registers.items())))
        if external_co.writes:
            report['assumptions'].append('External Co byte address/data writes recorded; register readback only under explicit byte-map hypotheses; hardware status, FIFO, audio and IRQ effects not modeled')
    if uim:
        report['uim_initialization'] = uim.state()
        if uim.writes:
            report['assumptions'].append('UIM initialization full writes recorded; no register readback, command effects, card presence, card responses or IRQ delivery modeled')
        if uim_no_card:
            report['assumptions'].append('Experimental UIM no-card: RX watermark (+0x120) writes accepted; no ATR bytes and no RX interrupt are ever produced')
        if uim_status_word is not None:
            report['assumptions'].append(f'Experimental static UIM UART status SR (+0x108) = {uim_status_word:#x} (msm_serial layout; RX FIFO always empty)')
    if i2c_control:
        report['i2c_control'] = i2c_control.state()
    if gstmr_frame_irq:
        report['gstmr_frame_irq'] = gstmr_irq_state
    if wcdma_stmr_events:
        report['wcdma_stmr_events'] = stmr_event_state
    if mdsp_search_done is not None:
        report['mdsp_search_done'] = search_state
    if tx_status is not None:
        report['rf_tx_status'] = tx_status.state()
    if timer_irq:
        report['timer_irq'] = dict(events=timer_irq_events, **timer_irq_state)
    if undefined_events or exceptions:
        report['undefined_instruction_traps'] = undefined_events
    if sdcc:
        report['sdcc_controller'] = sdcc.state()
        if sdcc_no_card:
            report['assumptions'].append('Experimental empty SDCC slot: every enabled command expecting a response immediately sets CMDTIMEOUT (0x04), others set CMDSENT (0x80); no card, response registers, timing, data transfers or SDCC IRQ modeled')
        report['assumptions'].append('SDCC initialization register subset at 0x50000000; control words and idle status assumed zero; active commands and data transfers not modeled')
    if nand:
        report['nand_controller'] = nand.state()
    if qdsp:
        report['qdsp_control'] = qdsp.state()
    if mdsp:
        report['mdsp_control'] = mdsp.state()
    if nv_override:
        report['nv_override'] = nv_override.state()
    if usb:
        report['usb_controller'] = usb.state()
        if usb_phy_a68_bits is not None:
            report['assumptions'].append(f'Unverified initial preserved low five bits of 0x80000A68 = {usb_phy_a68_bits:#x}; upper bits represented by zero only at original masked update; control word readback without PHY effects')
        if usb_phy_registers is not None:
            report['assumptions'].append('Experimental USB PHY port-0 byte reads: only explicitly seeded byte registers respond; command bit 30 clears immediately and response byte occupies bits 15:8; seed map is read-only, Function Control writes require a separate explicit option; no analog behavior or USB traffic modeled')
        if usb_phy_function_control is not None:
            report['assumptions'].append(f'Experimental ULPI Function Control seed {usb_phy_function_control:#x}; shared read aliases 4/5/6, write/set/clear semantics; immediate command completion, no analog effects or PHY RESET execution; other PHY writes unsupported')
        if usb_controller_reset:
            report['assumptions'].append('Experimental USB controller reset acknowledgement at 0x80002140: write 2, one busy poll returning 2 then cleared bit returning 0; time uncalibrated, register reset side effects and external PHY reset not modeled')
        if usb_otgsc_word is not None:
            report['assumptions'].append(f'Experimental OTGSC 0x800021A4 initial word {usb_otgsc_word:#x}: static input bits, retained controls/enables, W1C interrupt-status bits; common OTGSC layout assumed, no input transitions, timer toggle, physical control effects or USB IRQ delivery')
        if usb_phy_vendor_writes:
            report['assumptions'].append('Experimental ULPI vendor registers 0x30..0x3F: plain byte writes stored only into explicitly seeded addresses and read back; no set/clear aliases, vendor semantics or analog effects modeled')
        if usb_lpm_command_bits:
            report['assumptions'].append('Experimental USBCMD vendor bits 30/29 (msm_otg ULPI_STP_CTRL/ASYNC_INTR_CTRL) accepted via SetBits after reset and read back; STP/async-interrupt effects not modeled')
        if usb_phy_interface_control is not None:
            report['assumptions'].append(f'Experimental ULPI Interface Control seed {usb_phy_interface_control:#x}; aliases 7/8/9 write/set/clear, immediate; serial-mode and clock-suspend effects not modeled')
        if usb_ahb_config:
            report['assumptions'].append('Explicit initial USB AHB vendor words ' + ', '.join(f'{0x80002000+k:#x}={v:#x}' for k, v in sorted(usb_ahb_config.items())) + ' (MSM AHBBURST/AHBMODE layout); readable only by verified HAL Set/Clear/ClearAndSet RMW helpers; writes may change only perf-boost fields; no bus timing effects')
        if usb_portsc_status is not None:
            report['assumptions'].append(f'Explicit static PORTSC 0x80002184 status bits {usb_portsc_status:#x} outside PTS/PFSC/PHCD; full 32-bit read through verified HAL returns retained controls | status; no connect/resume/speed transitions, W1C change bits or port engine modeled')
        if usb_portsc_controls:
            report['assumptions'].append('Experimental PORTSC 0x80002184 control fields PTS/PFSC/PHCD (mask 0xC1800000) retained from the captured 0x80000000 write and kept across controller reset; readable only through masked HAL reader 0x01B0871E with a mask inside those fields; port status/connect bits, PHY suspend and speed negotiation not modeled')
        if usb_mode_register:
            report['assumptions'].append('Experimental USBMODE 0x800021A8: no reset value (read before write unsupported); writes limited to common CM/ES/SLOM/SDIS/VBPS bits 0x3F with CM idle/device/host and read back; no mode switch effects, device/host engine or USB traffic modeled')
        if usb_interrupt_mask:
            report['assumptions'].append('Experimental USBINTR 0x80002148 write-then-readback of enable mask bits 0x1FF; no initial/reset value, USB events, USBSTS or USB IRQ delivery modeled')
        if usb_caplength_byte is not None:
            report['assumptions'].append(f'Explicit USB CAPLENGTH byte hypothesis 0x80002100 = {usb_caplength_byte:#x}; byte read through verified HAL_hsusb_Read8 only; other capability fields require separate explicit models')
        if usb_hciversion_halfword is not None:
            report['assumptions'].append(f'Explicit USB HCIVERSION halfword hypothesis 0x80002102 = {usb_hciversion_halfword:#x}; 16-bit read through verified HAL helper only; no inference of adjacent capability fields')
        if usb_hwdevice_word is not None:
            report['assumptions'].append(f'Explicit USB HWDEVICE word hypothesis 0x8000200C = {usb_hwdevice_word:#x} (DC bit 0, DEVEP bits 5:1, MSM/ChipIdea ID-register layout); read-only through verified HAL; no endpoint engines modeled')
        if usb_hcsparams_word is not None:
            report['assumptions'].append(f'Explicit USB HCSPARAMS word hypothesis 0x80002104 = {usb_hcsparams_word:#x}; read-only structural capabilities through verified HAL; no port/companion engines or automatic values for other fields')
        report['assumptions'].append('USB startup word 0x80002184: only captured 0x80000000 write from verified HAL_hsusb_Write32 logged, this word has no readback or hardware effects; optional PHY viewport and reset acknowledgements described separately; no USB bus traffic, attached host or USB interrupts modeled')
    if usb_secondary:
        report['usb_secondary_command'] = usb_secondary.state()
        if usb2_portsc_status is not None:
            report['assumptions'].append(f'Explicit static second-core PORTSC 0x80003184 status {usb2_portsc_status:#x}; software fields PTS/PFSC/PHCD/WK*/PIC/PP retained from captured and HAL writes; CSC/PEC/OCC write-one-to-clear acknowledgements have no events to clear; connect, port reset, suspend and speed not modeled')
        if usb2_host_operational:
            report['assumptions'].append('Experimental second USB core host operational subset: USBCMD (RS/schedule enables/FLS/ITC/bit 27), USBINTR 0x3F, PERIODICLISTBASE (4K), ASYNCLISTADDR (32B), CONFIGFLAG, USBMODE retained via verified HAL; USBSTS reads only HCHalted = !RS immediately; schedules, frame index, port engine, events and USB IRQ not modeled')
        if usb2_controller_reset:
            report['assumptions'].append('Experimental second USB core ehci_reset at 0x80003140: writes 0 (stop) and 2 (HCRESET) through verified HAL_hsusb_Write32; HCRESET acknowledged after one busy poll, command word then 0; HCHalted/USBSTS, register reset effects and timing not modeled')
        if usb2_capability:
            report['assumptions'].append('Explicit second USB core capability seeds ' + ', '.join(f'{0x80003000+k:#x}={v:#x}' for k, v in sorted(usb2_capability.items())) + '; read-only through verified HAL Read8/16/32 only; values chosen per docs/USB_SECOND_CORE_RU.md, not read from hardware')
        report['assumptions'].append(f'Unverified initial second USB command word 0x80003140 = {usb_secondary_command_word:#x}; guarded OR update with 0x08000000 and word retention; captured 0xC1000000 write to 0x80003184 logged without readback; no hardware effects or other second-controller registers modeled')
    if counter:
        report['slow_counter'] = counter.state()
    if boot_reset:
        reset = report['boot_configuration']['reset_boot']
        reset['runtime_pointer'] = struct.unpack('<I', uc.mem_read(0x06746D1C, 4))[0]
        reset['runtime_words'] = list(struct.unpack('<3I', uc.mem_read(reset['payload_address'], 12)))
    report['cp15'] = dict(control=cp(1), translation_table=cp(2), domain_access=cp(3))
    report['trace_tail'] = list(trace)
    if diagnostics:
        report['memory_fill_tail'] = list(memory_fill_tail)
        report['qdsp_ready_trace'] = qdsp_ready_trace
        report['usb_context_trace'] = usb_context_trace
        report['usb_otgsc_trace'] = usb_otgsc_trace
        report['usb_capability_trace'] = usb_capability_trace
    report['registers'] = {f'r{i}': uc.reg_read(UC_ARM_REG_R0+i) for i in range(13)}
    report['registers'].update(pc=uc.reg_read(UC_ARM_REG_PC), cpsr=uc.reg_read(UC_ARM_REG_CPSR),
                               sp=uc.reg_read(UC_ARM_REG_SP), lr=uc.reg_read(UC_ARM_REG_LR))
    if report['stop'] in ('instruction_budget', 'time_budget'):
        # Read-only context distinguishes a local spin from the surrounding wait.
        pc = report['registers']['pc']
        thumb = bool(report['registers']['cpsr'] & 0x20)
        start = max(0, pc - 64) & ~(1 if thumb else 3)
        try:
            raw = guest_bytes(start, 192)
            report['stop_code_bytes'] = dict(pc=start, thumb=thumb, bytes=raw.hex())
            context_decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
            context_decoder.skipdata = True  # a preceding literal must not hide the live PC
            report['stop_code_context'] = [dict(pc=i.address, bytes=i.bytes.hex(),
                                                instruction=f'{i.mnemonic} {i.op_str}'.strip())
                                           for i in context_decoder.disasm(raw, start)]
        except (UcError, ValueError) as error:
            report['stop_code_context_error'] = str(error)
    if watch_pcs:
        report['watch_hits'] = {hex(a): dict(label=watch_pcs[a], hits=watch_hits.get(a, 0)) for a in watch_pcs}
    if live_file is not None:
        live('end', stop=report['stop'])
        live_file.close()
    if observer is not None:
        # Passive read of the final stack for a human-facing call-chain view; guest state is unchanged.
        stack_words = []
        for size in (4096, 256):  # deep enough for UI call chains; shorter near the stack top
            try:
                stack_words = list(struct.unpack(f'<{size // 4}I', guest_bytes(report['registers']['sp'], size)))
                break
            except (UcError, ValueError):
                pass
        host = irq.mddi_host if irq else None
        observer('stop', dict(report=report, stack_words=stack_words,
                              video_packets=host.video_packets if host else ()))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path)
    parser.add_argument('--out', type=Path, default=Path('analysis/first-run.json'))
    parser.add_argument('--instructions', type=int, default=20000)
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--ram', action='append', default=[], metavar='ADDRESS:SIZE',
                        help='Explicit extra physical RAM hypothesis; integers support 0x')
    parser.add_argument('--early-irq', action='store_true', help='Enable inferred early interrupt setup registers')
    parser.add_argument('--timer-setup', action='store_true', help='Accept observed timer setup write only; requires --early-irq')
    parser.add_argument('--exceptions', action='store_true', help='Deliver SVC and proven ARMv5 translation/domain aborts to guest vectors')
    parser.add_argument('--slow-counter', action='store_true', help='Enable inferred free-running counter with uncalibrated instruction clock')
    parser.add_argument('--bootinfo-ram', action='store_true', help='Map RAM pools inferred from the v7 bootinfo stream')
    parser.add_argument('--watchdog', action='store_true', help='Accept observed dog.c watchdog service writes without simulating expiry')
    parser.add_argument('--diagnostics', action='store_true', help='Read-only message snapshots at verified S0189128 diagnostic sites')
    parser.add_argument('--boot-config', action='store_true', help='Reconstruct shared config using original QCSBL and AMSS helper code')
    parser.add_argument('--boot-pboot', action='store_true', help='Build shared Progressive Boot Block using original QCSBL ELF parser')
    parser.add_argument('--boot-reset', action='store_true', help='Create ID 14 using original OEMSBL code with a cold-reset hypothesis')
    parser.add_argument('--gpio-setup', action='store_true', help='Enable inferred GPIO config ports and output/direction latches; requires --early-irq')
    parser.add_argument('--gpio-drive-reset', type=int, choices=range(8), default=None, help='Unverified initial drive-strength code for all GPIO; requires --gpio-setup')
    parser.add_argument('--clock-misc-reset', type=lambda v: int(v, 0), default=None, help='Unverified initial 9-bit misc clock control value; requires --early-irq')
    parser.add_argument('--clock-boot-bits', type=lambda v: int(v, 0), default=None, help='Experimental retained bits within 0x00160000 and bounded discarded-read representatives')
    parser.add_argument('--pll-initial-mode', type=int, choices=range(16), default=None, help='Unverified initial four-bit PLL mode; only mode/config readback is modeled')
    parser.add_argument('--mclk-initial-word', type=lambda v: int(v, 0), default=None, help='Unverified initial MCLK plan word for offsets 0x104/0x108/0x21C')
    parser.add_argument('--mclk-divider-bits', type=lambda v: int(v, 0), default=None, help='Unverified preserved bits of clock divider word 0x118 within 0x3FFFFFC0')
    parser.add_argument('--aux-clock94-bits', type=lambda v: int(v, 0), default=None, help='Unverified preserved bits of auxiliary control 0x94 within 0x3FF3FFFF')
    parser.add_argument('--aux-clock90-bits', type=lambda v: int(v, 0), default=None, help='Unverified preserved bits of auxiliary control 0x90 within 0x0018FFFF')
    parser.add_argument('--clock-inversion-word', type=lambda v: int(v, 0), default=None, help='Unverified initial 32-bit inversion words 0x124/0x128')
    parser.add_argument('--clock-a00-bit0', type=lambda v: int(v, 0), default=None, help='Unverified bit 0 of clock status 0x80000A00 (0 or 1)')
    parser.add_argument('--aux-clock04-bits', type=lambda v: int(v, 0), default=None, help='Unverified initial bits 0-1 of auxiliary control 0x04')
    parser.add_argument("--cgc-initial-word", type=lambda v: int(v, 0), default=None, help="Unverified initial 32-bit word shared by eight CGC registers")
    parser.add_argument("--pic-control-bits", type=lambda v: int(v, 0), default=None, help="Unverified preserved bits 1-2 of PIC control 0x8000046C")
    parser.add_argument("--pic-trigger-word", type=lambda v: int(v, 0), default=None, help="Unverified initial word shared by seven PIC trigger registers in two windows")
    parser.add_argument("--mao-irq-word", type=lambda v: int(v, 0), default=None, help="Unverified initial word shared by MAO controls 0x328/0x32C")
    parser.add_argument("--dmov-clock-bits", type=lambda v: int(v, 0), default=None, help="Unverified preserved bits of DMOV clock word 0x90005838 within 0x3FC")
    parser.add_argument("--dmov-bus-bits", type=lambda v: int(v, 0), default=None, help="Unverified preserved bits of DMOV bus word 0x904003D8 within 0xFFFFFC00")
    parser.add_argument("--dmov-debug-bit0", type=lambda v: int(v, 0), default=None, help="Unverified DBG_0 bit zero at guarded bit-test sites (0 or 1)")
    parser.add_argument("--dmov-start-status-bits", type=lambda v: int(v, 0), default=None, help="Unverified STATUS fields used by channel start within 0xF8000000")
    parser.add_argument('--mddi-reg', action='append', default=None, metavar='OFFSET=VALUE', help='Unverified initial MDDI host word at 0x80000800+OFFSET; enables the MDDI host model (repeatable)')
    parser.add_argument('--mdp-reg', action='append', default=None, metavar='OFFSET=VALUE', help='Unverified initial MDP word at 0x80000E00+OFFSET; enables the MDP window (repeatable)')
    parser.add_argument('--nand-controller', action='store_true', help='Enable the partial NAND controller model (status starts idle)')
    parser.add_argument('--sdcc-no-card', action='store_true', help='Empty SDCC slot: response commands time out immediately, others complete as sent')
    parser.add_argument('--sdcc-controller', action='store_true', help='Enable strict SDCC initialization-register model at 0x50000000')
    parser.add_argument('--timer-irq', action='store_true', help='Deliver PIC source 27 when the slow counter reaches the AMSS timer compare value (uncalibrated rate)')
    parser.add_argument('--clock-reset-c-word', type=lambda v: int(v, 0), default=None, help='Unverified initial reset word at 0x8000000C (latched readback)')
    parser.add_argument('--mdsp-clocks-off', type=int, choices=(0, 1), default=None, help='Unverified bit 14 of 0x9000509C (1 = MDSP clocks not running)')
    parser.add_argument('--qdsp-boot-handshake', action='store_true', help='Experimental image-0 DSP boot acknowledgement; requires QDSP control and verified S0189128')
    parser.add_argument('--usb-controller', action='store_true', help='Log captured first USB PHY startup write; no USB execution or status reads')
    parser.add_argument('--usb-phy-a68-bits', type=lambda v: int(v, 0), default=None, help='Unverified preserved low five bits of USB initialization word 0x80000A68; requires USB controller and early IRQ window')
    parser.add_argument('--usb-phy-reg', action='append', metavar='ADDRESS=BYTE', help='Explicit experimental USB PHY byte-register read hypothesis; unknown registers remain unsupported')
    parser.add_argument('--usb-phy-function-control', type=lambda v: int(v, 0), default=None, help='Explicit ULPI Function Control initial byte; enables shared read and write/set/clear aliases 4/5/6; RESET unsupported')
    parser.add_argument('--usb-controller-reset', action='store_true', help='Experimental acknowledgement of captured controller reset: one busy poll then completion; requires USB controller')
    parser.add_argument('--usb-secondary-command-word', type=lambda v: int(v, 0), default=None, help='Explicit initial word 0x80003140 for guarded second-controller startup subset; unknown accesses remain unsupported')
    parser.add_argument('--usb-otgsc-word', type=lambda v: int(v, 0), default=None, help='Explicit OTGSC 0x800021A4 seed: static inputs, digital controls and W1C flags; no USB IRQ or timer transitions')
    parser.add_argument('--usb-phy-vendor-writes', action='store_true', help='Store plain ULPI writes into seeded vendor PHY registers 0x30..0x3F; requires --usb-phy-reg')
    parser.add_argument('--usb-portsc-controls', action='store_true', help='Experimental PORTSC PTS/PFSC/PHCD retention for masked HAL reads only; no port status bits')
    parser.add_argument('--usb-mode-register', action='store_true', help='Experimental USBMODE 0x800021A8 write-then-readback of bits 0x3F; no reset value or mode effects')
    parser.add_argument('--usb-interrupt-mask', action='store_true', help='USBINTR 0x80002148 enable-mask write/readback only; no reset value, events or IRQ delivery')
    parser.add_argument('--usb-caplength-byte', type=lambda v: int(v, 0), default=None, help='Explicit CAPLENGTH read-only byte at 0x80002100; other capability fields remain unsupported')
    parser.add_argument('--usb-hciversion-halfword', type=lambda v: int(v, 0), default=None, help='Explicit read-only HCIVERSION halfword at 0x80002102; adjacent capability fields remain unsupported')
    parser.add_argument('--usb-phy-interface-control', type=lambda v: int(v, 0), default=None, help='ULPI Interface Control initial byte; enables aliases 7/8/9')
    parser.add_argument('--usb-lpm-command-bits', action='store_true', help='Accept USBCMD bits 30/29 SetBits after reset')
    parser.add_argument('--uim-no-card', action='store_true', help='SIM slot empty: accept RX watermark, never deliver an ATR')
    parser.add_argument('--uim-status-word', type=lambda v: int(v, 0), default=None, help='Static UIM UART SR value (needs --uim-no-card)')
    parser.add_argument('--i2c-tsc2007-result', type=lambda v: int(v, 0), default=None, help='Model a TSC2007 at I2C 0x48 returning this 12-bit conversion')
    parser.add_argument('--rf-pdm-control-word', type=lambda v: int(v, 0), default=None, help='Initial RF AGC PDM control word at 0x90001400; enables the PDM block')
    parser.add_argument('--rtr6285-reg', action='append', default=None, metavar='ADDR=VALUE', help='RTR6285 byte register hypothesis over aux SBI channel 1 (repeatable; use --rtr6285-reg none for an empty set)')
    parser.add_argument('--sleepctl-status', type=lambda v: int(v, 0), default=None, help='Static sleep controller status word (+0x24); enables the sleep controller model')
    parser.add_argument('--usb-ahb-config', action='append', help='Initial first-core AHB vendor word OFFSET=VALUE for 0x90/0x98/0x9C (RMW by perf boost)')
    parser.add_argument('--usb2-portsc-status', type=lambda v: int(v, 0), default=None, help='Static second-core PORTSC status bits (e.g. 0 = nothing attached); requires --usb2-host-operational')
    parser.add_argument('--usb2-host-operational', action='store_true', help='Second USB core host operational register subset with HCHalted derived from Run/Stop')
    parser.add_argument('--usb2-controller-reset', action='store_true', help='Second USB core ehci_reset stop/HCRESET acknowledgement after one busy poll')
    parser.add_argument('--usb2-cap', action='append', help='Second USB core capability seed OFFSET=VALUE for 0x100 (byte), 0x102 (halfword), 0x104 (word)')
    parser.add_argument('--usb-portsc-status', type=lambda v: int(v, 0), default=None, help='Explicit static PORTSC status bits outside 0xC1800000 for full HAL reads; requires --usb-portsc-controls')
    parser.add_argument('--usb-hwdevice-word', type=lambda v: int(v, 0), default=None, help='Explicit read-only HWDEVICE word at 0x8000200C (DC bit 0, DEVEP bits 5:1)')
    parser.add_argument('--usb-hcsparams-word', type=lambda v: int(v, 0), default=None, help='Explicit read-only HCSPARAMS word at 0x80002104; no port or companion-controller engine')
    parser.add_argument('--mdsp-control', action='store_true', help='Modem DSP control word 0x91C00000 (writes 3/2 to +0 logged); DSP banks need --ram 0x91000000:0xC00000')
    parser.add_argument('--mdsp-start-ack', type=lambda s: int(s, 0), default=None, help='Experimental non-zero halfword written to 0x91200024 after an mDSP 3->2 start')
    parser.add_argument('--adie-adc-code', action='append', default=None, metavar='CH=CODE', help='Unverified 8-bit ADIE ADC result for PMIC AMUX channel CH (conversion done at once)')
    parser.add_argument('--co-host-status', action='store_true', help='Experimental Yamaha MA host status port (FIFOs empty, never busy, read-ready after a read packet)')
    parser.add_argument('--ma-reg', action='append', default=None, metavar='ADDR=VALUE', help='Unverified MA internal register byte for packet reads (needs --co-host-status)')
    parser.add_argument('--nv-dump', default=None, help='Experimental: answer NV reads from a real-phone dump made by tools/nv_dump.py (S0189128 only)')
    parser.add_argument('--wcdma-dl-latches', type=lambda v: int(v, 0), help='WCDMA downlink init words as latches; value read before any write')
    parser.add_argument('--wcdma-stmr-running', action='store_true', help='Experimental: WCDMA STMR latch 0x90004824 / count 0x90004830 from the instruction time base')
    parser.add_argument('--gstmr-running', action='store_true', help='Experimental: GSTMR status counts with the frame tick (needs --gstmr-frame-irq)')
    parser.add_argument('--gstmr-frame-irq', type=int, help='Experimental: request GSTMR PIC source 19 every N instructions (GSM frame about 19361)')
    parser.add_argument('--adie-reg', action='append', help='Unverified ADIE register value before any write, ADDR=VALUE (repeatable)')
    parser.add_argument('--sbi-hw-request', action='store_true', help='Accept HAL_sbi_HwRequestEnable stores (0x9000550C/54C, 0x80004604/644)')
    parser.add_argument('--rf-rxfe-latches', type=lambda v: int(v, 0), help='RX front-end config words as latches; value read before any write')
    parser.add_argument('--rf-lna-writes', action='store_true', help='Accept the constant RX LNA/mixer stores at 0x90001404..0x474 (no effects)')
    parser.add_argument('--pic-raw-status', action='store_true', help='PIC bank 0 status 0x80000474 from modeled requests only (other lines idle)')
    parser.add_argument('--gstmr-count-word', type=lambda v: int(v, 0), help='Unverified: constant GSTMR status word 0x90006000 (bits 4..18)')
    parser.add_argument('--mdsp-wcdma-ready', type=lambda v: int(v, 0), help='Experimental: halfword the DSP puts at 0x91000BBC when it enables WCDMA module 0x40 (needs --mdsp-module-ack)')
    parser.add_argument('--mdsp-gsm-ready', type=lambda v: int(v, 0), help='Experimental: halfword the DSP puts at 0x912033F8 when it enables GSM module 0x20 (needs --mdsp-module-ack)')
    parser.add_argument('--watch-pc', action='append', metavar='ADDR[=LABEL]', help='Log each arrival at this PC to --event-log (first 16 hits, then powers of two); repeatable')
    parser.add_argument('--stop-at-pc', action='append', type=lambda v: int(v, 0), metavar='ADDR', help='End the run before the instruction at ADDR executes; repeatable')
    parser.add_argument('--event-log', help='Append live JSON-line events (watched PCs, guest diagnostics, progress, end) to this file while running')
    parser.add_argument('--progress-every', type=int, default=None, help='Write a progress event to --event-log every N instructions')
    parser.add_argument('--snapshot-at', type=int, default=None, metavar='N', help='Save guest memory, CPU and model state to --snapshot after N instructions, then go on')
    parser.add_argument('--snapshot', default=None, metavar='FILE', help='Snapshot file written at --snapshot-at')
    parser.add_argument('--resume', default=None, metavar='FILE', help='Start from a snapshot taken with the same firmware and guest options (tooling flags may differ)')
    parser.add_argument('--wcdma-stmr-events', action='store_true', help='Experimental: WCDMA STMR events fire from the running chip count and raise PIC sources 1/2/3 (needs --wcdma-stmr-running, --early-irq, --pic-raw-status)')
    parser.add_argument('--resume-option-change', action='append', default=[], metavar='OPTION', help='probe option allowed to differ from the snapshot given to --resume (recorded as an assumption)')
    parser.add_argument('--function-return', action='append', default=[], metavar='ENTRY=VALUE', help='UI fast-path shortcut: skip the function at ENTRY and return VALUE in r0; repeatable')
    parser.add_argument('--mdsp-sync-status-ok', action='store_true', help='Experimental: completed sync commands get status 0 (accepted); needs --mdsp-sync-done')
    parser.add_argument('--mdsp-search-done', type=int, default=None, metavar='INSTRUCTIONS', help='Experimental: search commands (codes 1..5) complete with mDSP event 1/2 after this many instructions; needs --mdsp-sync-done')
    parser.add_argument('--mddi-irq-any-boundary', action='store_true', help='Deliver the MDDI host IRQ at any instruction boundary (default: only at the idle point 0xF000816C)')
    parser.add_argument('--ma-irq', type=int, help='Experimental Yamaha MA IRQ: FIFO drains N instructions after the last data write (GPIO 38, vector 42)')
    parser.add_argument('--ma-intermediate-reg', action='append', help='Yamaha MA intermediate register INDEX=BYTE (status-port selected, data via +2)')
    parser.add_argument('--ma-power-ready', action='store_true', help='Derive Yamaha MA power-ready Co 0x80 from Co 0x66 (needs --co-reg 0x66=...)')
    parser.add_argument('--function-returns-guarded', default=None, help='JSON {"0xADDR": [value, "code hex"]}: skip a function only while its code bytes match')
    parser.add_argument('--fast', action='store_true', help='Fast mode: no per-instruction hook; device, timer and IRQ checks at block boundaries (see assumptions)')
    parser.add_argument('--cover-switch', default=None, help='Experimental camera cover (hold) switch as JSON {"at": N, "level": 0|1}: GPIO 41 level from N on')
    parser.add_argument('--power-key-press', default=None, help='Experimental power/End key as JSON {"at": N, "release": M}')
    parser.add_argument('--key-press', default=None, help='Experimental side key as JSON {"at": N, "release": M, "key": K} with K one of 0x1C, 0x1D, 0x1E (decimal 28, 29, 30)')
    parser.add_argument('--touch-press', default=None, help='Experimental touch as JSON {"at": N, "release": M, "x": X, "y": Y, "z1": Z1, "z2": Z2} (raw 12-bit TSC2007 conversions)')
    parser.add_argument('--halt-skip', type=int, help='On a halt pulse (0x80000204) jump at most N instructions to the next modeled event (timer match, GSTMR frame, touch)')
    parser.add_argument('--idle-skip-pc', action='append', default=[], help='Address of an idle loop point treated as a halt for --halt-skip (repeatable)')
    parser.add_argument('--counter-scale', type=int, help='Instructions per 32 kHz slow-counter tick (default 128); higher = faster guest CPU against guest timers')
    parser.add_argument('--mddi-short-list-delay', type=int, help='Lists without video packets complete after N instructions (needs --mddi-list-delay)')
    parser.add_argument('--mddi-list-delay', type=int, default=None, help='MDDI forward link list completes this many instructions after PRI_PTR (default: at once)')
    parser.add_argument('--mdp-script-done', action='store_true', help='Experimental: an MDP script completes at once (status +0x24 bit 1, PIC vector 35); the script is not executed')
    parser.add_argument('--rf-tx-status', type=lambda v: int(v, 0), default=None, help='Unverified read-only word 0x90001470 (bit 0 = TX on, rfagc_is_tx_on)')
    parser.add_argument('--mdsp-sync-done', action='store_true', help='Experimental: DSP completes each sync command at once (event-0 flag + PIC vector 15); needs --mdsp-module-ack')
    parser.add_argument('--mdsp-module-ack', action='store_true', help='Experimental: DSP confirms module enable (mask copy to 0x91400384) with PIC vector 15')
    parser.add_argument('--mdsp-mailbox-ack', action='store_true', help='Experimental: control +8 strobe (bit 31) makes the DSP clear mailbox flag 0x912000B4 at once')
    parser.add_argument('--qdsp-control', action='store_true', help='Log QDSP control word writes at 0x70C00000 (+0, +0x10); DSP memory itself needs --ram')
    parser.add_argument('--i2c-status-word', type=lambda v: int(v, 0), default=None, help='Unverified constant hardware I2C STATUS word at 0x80000A4C (0 = idle, no read data)')
    parser.add_argument('--trace-every', type=int, default=1, help='Decode one trace instruction in N; every guest instruction still executes and is counted; faults decoded on demand')
    parser.add_argument('--nand-pdl-payloads', action='store_true', help='Back NAND with PDL payload sections at their directory addresses; requires reconstructed MIBIB')
    parser.add_argument('--nand-mibib-from-pdl', action='store_true', help='Experimental synthetic MIBIB using the PDL table; unbacked NAND erased')
    parser.add_argument('--nand-erased', action='store_true', help='Unverified: the whole NAND array is erased')
    parser.add_argument('--nand-reg', action='append', default=None, metavar='OFFSET=VALUE', help='Unverified initial NAND controller word at 0x60000000+OFFSET; enables the controller window (repeatable)')
    parser.add_argument('--nand-select-word', type=lambda v: int(v, 0), default=None, help='Unverified initial 7-bit NAND select word at 0x80000380')
    parser.add_argument('--flash-type-bit0', type=int, choices=(0, 1), default=None, help='Unverified bit 0 of 0x80000274 read by flash_msm_get_device_type (1 = NAND)')
    parser.add_argument('--mdp-debug-bus', action='append', default=None, metavar='INDEX=VALUE', help='Unverified MDP debug bus word read at +0x40 for index INDEX written to +0x00 (repeatable)')
    parser.add_argument('--gpio-input-bits', action='append', default=None, metavar='BANK=VALUE', help='Unverified external levels of input GPIO pins in bank 0, 1, 4 or 5 (repeatable)')
    parser.add_argument('--mddi-client-reg', action='append', default=None, metavar='ADDR=VALUE', help='Unverified MDDI client (panel) register value returned to register reads (repeatable)')
    parser.add_argument('--hw-revision-word', type=lambda v: int(v, 0), default=None, help='Unverified read-only chip revision word 0x80000A40')
    parser.add_argument('--co-reg', action='append', default=None, metavar='ADDR=VALUE', help='Unverified initial external Co register byte; enables byte-map readback (repeatable)')
    parser.add_argument('--probe-idle-irq-count', type=int, default=1, help='Bounded experimental pulse count 1..64; repeats require explicit source and spacing')
    parser.add_argument('--probe-idle-irq-spacing', type=int, default=None, help='Uncalibrated minimum guest instructions between repeated idle IRQ probes')
    parser.add_argument('--probe-idle-irq-source', type=lambda v: int(v, 0), default=None, help='Explicit experimental PIC source 0..50 for idle IRQ; respects 25/26 enable banks')
    parser.add_argument('--probe-idle-irq', action='store_true', help='Experimental one-shot IRQ at verified idle site; no timer/PIC source assumed')
    parser.add_argument('--i2c-control-word', action='append', default=None, metavar='OFFSET=VALUE', help='Unverified initial I2C halfword at offset 8 or 0xA (repeatable)')
    parser.add_argument('--clock-reset-word', type=lambda v: int(v, 0), default=None, help='Unverified initial 32-bit word at 0x80000008; physical reset effects not modeled')
    parser.add_argument('--adie-a04-bits', type=lambda v: int(v, 0), default=None, help='Unverified initial bits of ADIE control 0x80000A04 within 0x3EFBF')
    parser.add_argument('--pmic-fill', type=lambda v: int(v, 0), default=None, help='Unverified value for every PMIC register not given by --pmic-reg')
    parser.add_argument('--bbrx-reg', action='append', default=None, metavar='ADDR=VALUE', help='Unverified initial BBRX (aux SBI channel 2) register byte (repeatable)')
    parser.add_argument('--pmic-reg', action='append', default=None, metavar='ADDR=VALUE', help='Unverified initial PMIC register byte (repeatable)')
    parser.add_argument('--ssbi-busy-bit0', type=lambda v: int(v, 0), default=None, help='Unverified busy bit of SSBI-like channel status polls (0 ready, 1 busy)')
    parser.add_argument('--hw-misc-word', type=lambda v: int(v, 0), default=None, help='Unverified initial word for preserved bits of hw_misc 0x90005808/80C')
    parser.add_argument("--timer-write-status-bit0", type=lambda v: int(v, 0), default=None, help="Unverified post-write timer status bit at guarded site (0 retries, 1 returns)")
    args = parser.parse_args()
    path = args.firmware or next(Path('sky-pandora-sources').rglob('*.pdl'))
    regions = [tuple(int(v, 0) for v in item.split(':')) for item in args.ram]
    if any(len(region) != 2 for region in regions):
        parser.error('--ram requires ADDRESS:SIZE')
    result = probe(Firmware(path), args.instructions, args.seconds, regions, args.early_irq, args.timer_setup, args.exceptions, args.slow_counter, args.bootinfo_ram, args.watchdog, args.diagnostics, args.boot_config, args.boot_pboot, args.boot_reset, args.gpio_setup, args.gpio_drive_reset, args.clock_misc_reset, args.clock_boot_bits, args.pll_initial_mode, args.mclk_initial_word, args.mclk_divider_bits, args.aux_clock94_bits, args.aux_clock90_bits, args.clock_inversion_word, args.cgc_initial_word, args.aux_clock04_bits, args.clock_a00_bit0, args.pic_control_bits, args.pic_trigger_word, args.mao_irq_word, args.dmov_clock_bits, args.dmov_bus_bits, args.dmov_debug_bit0, args.dmov_start_status_bits, args.timer_write_status_bit0, args.hw_misc_word, args.ssbi_busy_bit0, None if args.pmic_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.pmic_reg)}, args.pmic_fill, args.adie_a04_bits, None if args.bbrx_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.bbrx_reg)}, args.clock_reset_word, None if args.i2c_control_word is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.i2c_control_word)}, args.probe_idle_irq, args.probe_idle_irq_source, args.probe_idle_irq_count, args.probe_idle_irq_spacing, None if args.co_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.co_reg)}, args.hw_revision_word, None if args.mddi_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.mddi_reg)}, None if args.mddi_client_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.mddi_client_reg)}, None if args.gpio_input_bits is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.gpio_input_bits)}, None if args.mdp_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.mdp_reg)}, None if args.mdp_debug_bus is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.mdp_debug_bus)}, args.flash_type_bit0, args.nand_controller, args.nand_select_word, None if args.nand_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.nand_reg)}, args.nand_erased, args.nand_mibib_from_pdl, args.nand_pdl_payloads, args.trace_every, args.i2c_status_word, args.qdsp_control, args.mdsp_clocks_off, args.clock_reset_c_word, args.timer_irq, args.sdcc_controller, args.qdsp_boot_handshake, args.usb_controller, args.usb_phy_a68_bits, None if args.usb_phy_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.usb_phy_reg)}, args.usb_phy_function_control, args.usb_controller_reset, args.usb_secondary_command_word, args.usb_otgsc_word, args.usb_mode_register, args.usb_portsc_controls, args.usb_phy_vendor_writes, args.usb_interrupt_mask, args.usb_caplength_byte, args.usb_hciversion_halfword, args.usb_hcsparams_word, args.sdcc_no_card, args.usb_hwdevice_word, args.usb_portsc_status, None if args.usb2_cap is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.usb2_cap)}, args.usb2_controller_reset, args.usb2_host_operational, args.usb2_portsc_status, None if args.usb_ahb_config is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.usb_ahb_config)}, args.usb_phy_interface_control, args.usb_lpm_command_bits, args.uim_no_card, args.uim_status_word, args.i2c_tsc2007_result, args.rf_pdm_control_word, None if args.rtr6285_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.rtr6285_reg if item != 'none')}, args.sleepctl_status, args.mdsp_control, args.mdsp_start_ack, args.mdsp_mailbox_ack, args.nv_dump, args.co_host_status, None if args.ma_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.ma_reg)}, None if args.adie_adc_code is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.adie_adc_code)}, args.mdsp_module_ack, args.mdsp_gsm_ready, args.gstmr_count_word, args.pic_raw_status, args.rf_lna_writes, args.rf_rxfe_latches, args.sbi_hw_request, None if args.adie_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.adie_reg)}, args.gstmr_frame_irq, args.mdsp_wcdma_ready, args.gstmr_running, args.wcdma_stmr_running, args.wcdma_dl_latches, args.mdsp_sync_done, args.wcdma_stmr_events, args.mdsp_sync_status_ok, args.mdsp_search_done, args.rf_tx_status,
                   {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.function_return)},
                   mdp_script_done=args.mdp_script_done,
                   mddi_irq_any_boundary=args.mddi_irq_any_boundary,
                   mddi_list_delay=args.mddi_list_delay,
                   mddi_short_list_delay=args.mddi_short_list_delay,
                   counter_scale=args.counter_scale,
                   halt_skip=args.halt_skip,
                   idle_skip_pcs=[int(a, 0) for a in args.idle_skip_pc] or None,
                   touch_press=None if args.touch_press is None else json.loads(args.touch_press),
                   key_press=None if args.key_press is None else json.loads(args.key_press),
                   power_key_press=None if args.power_key_press is None else json.loads(args.power_key_press),
                   cover_switch=None if args.cover_switch is None else json.loads(args.cover_switch),
                   fast=args.fast,
                   function_returns_guarded=None if args.function_returns_guarded is None else {int(k, 0): v for k, v in json.loads(args.function_returns_guarded).items()},
                   ma_power_ready=args.ma_power_ready,
                   ma_irq=args.ma_irq,
                   ma_intermediate_registers=None if args.ma_intermediate_reg is None else {int(a, 0): int(v, 0) for a, v in (item.split('=') for item in args.ma_intermediate_reg)},
                   watch_pcs=None if args.watch_pc is None else dict(
                       (int(item.split('=')[0], 0), item.split('=', 1)[1] if '=' in item else item) for item in args.watch_pc),
                   stop_at_pcs=args.stop_at_pc, event_log=args.event_log, progress_every=args.progress_every,
                   snapshot_at=args.snapshot_at, snapshot_path=args.snapshot, resume_from=args.resume,
                   resume_option_changes=tuple(args.resume_option_change))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"Stop: {result['stop']}; instructions: {result['instructions']}; PC: {result['registers']['pc']:#x}")
    if result['unmapped']:
        print(f"Unmapped: {result['unmapped']['address']:#x}")
    print(f"Report: {args.out}")


if __name__ == '__main__':
    main()
