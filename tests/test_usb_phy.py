"""Bounded PHY read protocol and original firmware command/poll/data path."""
from pathlib import Path
from copy import deepcopy
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister
from emulator.firmware import Firmware


class USBPHYReadTests(unittest.TestCase):
    def test_only_explicit_registers_and_port_zero_reads_respond(self):
        device = USBStartupControl(phy_registers={0x15: 0xA5})
        with self.assertRaises(UnsupportedRegister):
            device.read(0x170, 4)
        device.write(0x170, 4, 0x40150000)
        self.assertEqual(device.read(0x170, 4), 0x0015A500)
        self.assertEqual(device.read(0x170, 4), 0x0015A500)
        before = deepcopy(device.state())
        for value in (0x40060000, 0x60150000, 0x41150000, 0x40150001):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x170, 4, value)
        self.assertEqual(device.state(), before)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x170, 2)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().write(0x170, 4, 0x40150000)
        for registers in ({0x100: 0}, {0x15: 256}, {-1: 0}):
            with self.assertRaises(ValueError):
                USBStartupControl(phy_registers=registers)

    def test_original_phy_read_driver_polls_completion_and_extracts_response(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_SP,
                                       UC_ARM_REG_LR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        for data in (0, 0xA5):
            with self.subTest(data=data):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for base in (0x238000, 0x249000, 0x1B08000, 0x030CD000, 0x2000, 0x3000, 0x4000):
                    uc.mem_map(base, 0x1000)
                for base in (0x238000, 0x249000, 0x1B08000):
                    segment = next(s for s in firmware.segments if s.virtual <= base < s.virtual+s.file_size)
                    offset = segment.offset+base-segment.virtual
                    uc.mem_write(base, firmware.data[offset:offset+0x1000])
                uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
                uc.mem_write(0x2004, struct.pack('<I', 0xFAD02000))
                uc.mem_write(0x200C, struct.pack('<I', 0x3000))
                uc.mem_write(0x2010, b'\x01')
                uc.mem_write(0x3010, b'\xCC')
                device = USBStartupControl(phy_registers={0x15: data})
                def read(engine, offset, size, user):
                    self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086D6)
                    return device.read(offset, size)
                def write(engine, offset, size, value, user):
                    self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B0870C)
                    device.write(offset, size, value)
                uc.mmio_map(0xFAD02000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x4001)
                for index, value in enumerate((0, 0, 0x15, 0x3010)):
                    uc.reg_write(UC_ARM_REG_R0+index, value)
                # All instructions, veneers, poll and byte extraction are original.
                uc.emu_start(0x238187, 0x4000, count=1000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0)
                self.assertEqual(bytes(uc.mem_read(0x3010, 1)), bytes([data]))
                self.assertEqual(device.viewport_reads, 2)
                self.assertEqual(device.viewport_events[0]['command'], 0x40150000)
