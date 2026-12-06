"""Guarded second USB command word and the original HAL OR helper."""
from copy import deepcopy
from pathlib import Path
import struct
import unittest

from emulator.devices import USBSecondaryCommand, UnsupportedRegister
from emulator.firmware import Firmware


class USBSecondaryTests(unittest.TestCase):
    def test_only_captured_word_update_is_supported(self):
        device = USBSecondaryCommand(0x10001)
        self.assertEqual(device.read(0x140, 4, 0x1B0873A), 0x10001)
        before = deepcopy(device.state())
        for offset, size, pc in ((0x144, 4, 0x1B0873A), (0x140, 2, 0x1B0873A), (0x140, 4, 0x1B086D6)):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, size, pc)
        for value, pc in ((0x08000000, 0x1B0873E), (0x08010001, 0x1B0870C)):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x140, 4, value, pc)
        self.assertEqual(device.state(), before)
        device.write(0x140, 4, 0x08010001, 0x1B0873E)
        self.assertEqual(device.word, 0x08010001)
        device.write(0x184, 4, 0xC1000000, 0x1B0870C)
        self.assertEqual(device.port_setup_writes, [0xC1000000])
        with self.assertRaises(UnsupportedRegister):
            device.read(0x184, 4, 0x1B086D6)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x184, 4, 0x80000000, 0x1B0870C)
        self.assertFalse(device.state()['hardware_effects_modeled'])
        for value in (None, -1, 0x100000000):
            with self.assertRaises(ValueError):
                USBSecondaryCommand(value)

    def test_original_setbits_preserves_seed_and_selects_second_controller(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_SP,
                                       UC_ARM_REG_PC, UC_ARM_REG_LR)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        for seed in (0, 0x10001, 0xA0000001, 0xFFFFFFFF):
            with self.subTest(seed=seed):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for base in (0x1B08000, 0x1C5F000, 0x030CD000, 0x2000, 0x4000, 0xFAD02000):
                    uc.mem_map(base, 0x1000)
                segment = next(s for s in firmware.segments if s.virtual <= 0x1B08000 < s.virtual+s.file_size)
                offset = segment.offset+0x1B08000-segment.virtual
                uc.mem_write(0x1B08000, firmware.data[offset:offset+0x1000])
                uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
                uc.mem_write(0x2004, struct.pack('<I', 0xFAD02000))
                uc.mem_write(0x2018, struct.pack('<I', 0xFAD03000))
                uc.mem_write(0xFAD02140, struct.pack('<I', 0x12345678))
                # Only critical-section service is isolated; full RMW helper is original.
                uc.mem_write(0x1C5F760, struct.pack('<II', 0xE3A00001, 0xE12FFF1E))
                device = USBSecondaryCommand(seed)
                uc.mmio_map(0xFAD03000, 0x1000,
                    lambda engine, offset, size, data: device.read(offset, size, engine.reg_read(UC_ARM_REG_PC)), None,
                    lambda engine, offset, size, value, data: device.write(offset, size, value, engine.reg_read(UC_ARM_REG_PC)), None)
                uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x4001)
                for index, value in enumerate((1, 0x140, 0x08000000)):
                    uc.reg_write(UC_ARM_REG_R0+index, value)
                uc.emu_start(0x1B08725, 0x4000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
                self.assertEqual(device.word, seed | 0x08000000)
                self.assertEqual(device.reads, 1)
                uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x4001)
                for index, value in enumerate((1, 0x184, 0xC1000000)):
                    uc.reg_write(UC_ARM_REG_R0+index, value)
                uc.emu_start(0x1B086FF, 0x4000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
                self.assertEqual(device.port_setup_writes, [0xC1000000])
                self.assertEqual(device.word, seed | 0x08000000)
                self.assertEqual(bytes(uc.mem_read(0xFAD02140, 4)), struct.pack('<I', 0x12345678))


class USBSecondHostCoreTests(unittest.TestCase):
    CAP = {0x100: 0x40, 0x102: 0x0100, 0x104: 0x00010011, 0x108: 0x6}

    def test_capability_seeds_only_through_verified_readers(self):
        device = USBSecondaryCommand(0, self.CAP)
        self.assertEqual(device.read(0x100, 1, 0x1B086B6), 0x40)
        self.assertEqual(device.read(0x102, 2, 0x1B086C6), 0x0100)
        self.assertEqual(device.read(0x108, 4, 0x1B086D6), 0x6)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x100, 4, 0x1B086D6)
        for bad in ({0x10C: 0}, {0x100: 0x100}):
            with self.assertRaises(ValueError):
                USBSecondaryCommand(0, bad)

    def test_ehci_reset_then_enable_sequence(self):
        device = USBSecondaryCommand(0, self.CAP, controller_reset=True, host_operational=True)
        device.write(0x140, 4, 0x08000000, 0x1B0873E)  # Captured early SetBits.
        device.write(0x140, 4, 0, 0x1B0870C)            # ehci_reset: stop
        self.assertEqual(device.read(0x144, 4, 0x1B086D6), 0x1000)  # halted
        device.write(0x140, 4, 2, 0x1B0870C)            # HCRESET
        self.assertEqual([device.read(0x140, 4, 0x1B086D6) & 2 for _ in range(2)], [2, 0])
        device.write(0x1A8, 4, 0x13, 0x1B0870C)          # USBMODE host + SDIS
        device.write(0x158, 4, 0x0A8C7E42, 0x1B0870C)    # QH link with type bits
        self.assertEqual(device.read(0x158, 4, 0x1B086D6), 0x0A8C7E40)
        device.write(0x140, 4, 0x20031, 0x1B0870C)       # Run, schedules, ITC=2
        device.write(0x180, 4, 1, 0x1B0870C)
        self.assertEqual(device.read(0x144, 4, 0x1B086D6), 0)  # running: HCHalted clear
        device.write(0x148, 4, 0x3F, 0x1B0870C)
        state = device.state()['host_operational']
        self.assertEqual(state['registers'], {'0x158': 0x0A8C7E40, '0x180': 1, '0x148': 0x3F})
        self.assertEqual(state['mode_register']['controller_mode'], 'host')
        for offset, value in ((0x140, 0x40), (0x148, 0x40), (0x180, 2), (0x160, 0)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, 4, value, 0x1B0870C)

    def test_host_registers_require_reset_model(self):
        with self.assertRaises(ValueError):
            USBSecondaryCommand(0, host_operational=True)


class USBSecondPortTests(unittest.TestCase):
    def test_empty_port_power_on_and_w1c_acknowledgement(self):
        device = USBSecondaryCommand(0, controller_reset=True, host_operational=True, portsc_status=0)
        device.write(0x184, 4, 0xC1000000, 0x1B0870C)  # Captured early port setup (PTS=3, PFSC).
        self.assertEqual(device.read(0x184, 4, 0x1B086D6), 0xC1000000)
        device.write(0x184, 4, 0xC1001000, 0x1B0870C)  # SetPortFeature(PORT_POWER)
        device.write(0x184, 4, 0xC100102A, 0x1B0870C)  # W1C acknowledgements: nothing to clear
        self.assertEqual(device.read(0x184, 4, 0x1B086D6), 0xC1001000)
        for value in (0xC1001100, 0xC1001004, 0xC1001080):  # Port reset, enable, suspend
            with self.assertRaises(UnsupportedRegister):
                device.write(0x184, 4, value, 0x1B0870C)
        for status in (0x1000, 0x2):
            with self.assertRaises(ValueError):
                USBSecondaryCommand(0, controller_reset=True, host_operational=True, portsc_status=status)
