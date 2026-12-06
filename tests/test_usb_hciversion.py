"""Explicit version halfword and the firmware's actual 16-bit HAL access."""
from pathlib import Path
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister


class USBHCIVersionTests(unittest.TestCase):
    def test_version_is_explicit_readonly_halfword_without_adjacent_fields(self):
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x102, 2)
        for version in (0x0095, 0x0100, 0xFFFF):
            controller = USBStartupControl(hciversion_halfword=version)
            self.assertEqual(controller.read(0x102, 2), version)
            self.assertEqual(controller.state()['capability_header']['hciversion_reads'], 1)
            for offset, size in ((0x102, 1), (0x100, 4), (0x104, 4)):
                with self.assertRaises(UnsupportedRegister):
                    controller.read(offset, size)
            with self.assertRaises(UnsupportedRegister):
                controller.write(0x102, 2, version)
        for invalid in (-1, 0x10000, 256.0):
            with self.assertRaises(ValueError):
                USBStartupControl(hciversion_halfword=invalid)

    def test_original_halfword_hal_reads_version_without_byte_truncation(self):
        from emulator.firmware import Firmware
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_SP,
                                       UC_ARM_REG_LR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for base in (0x1B08000, 0x030CD000, 0x2000, 0x4000):
            uc.mem_map(base, 0x1000)
        segment = next(s for s in firmware.segments if s.virtual <= 0x1B08000 < s.virtual+s.file_size)
        offset = segment.offset+0x1B08000-segment.virtual
        uc.mem_write(0x1B08000, firmware.data[offset:offset+0x1000])
        uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
        uc.mem_write(0x2004, struct.pack('<I', 0xFAD02000))
        controller = USBStartupControl(hciversion_halfword=0x0100)
        def read(engine, offset, size, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086C6)
            return controller.read(offset, size)
        uc.mmio_map(0xFAD02000, 0x1000, read, None, None, None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        uc.reg_write(UC_ARM_REG_LR, 0x4001)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R0+1, 0x102)
        uc.emu_start(0x1B086BB, 0x4000, count=100)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x0100)
