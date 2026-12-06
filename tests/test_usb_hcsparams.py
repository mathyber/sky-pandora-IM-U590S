"""Explicit host structural capabilities and firmware port-count extraction."""
from pathlib import Path
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister


class USBHCSParamsTests(unittest.TestCase):
    def test_explicit_readonly_word_does_not_supply_other_capabilities(self):
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x104, 4)
        controller = USBStartupControl(hcsparams_word=0x00010011)
        self.assertEqual(controller.read(0x104, 4), 0x00010011)
        self.assertEqual(controller.state()['capability_header']['hcsparams_port_count'], 1)
        for offset, size in ((0x104, 2), (0x108, 4), (0x124, 4)):
            with self.assertRaises(UnsupportedRegister):
                controller.read(offset, size)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x104, 4, 0x00010011)
        for invalid in (-1, 0x100000000, 1.0):
            with self.assertRaises(ValueError):
                USBStartupControl(hcsparams_word=invalid)

    def test_original_hal_and_driver_extract_the_supplied_port_count(self):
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
        for word, ports in ((0x00010011, 1), (0x00010012, 2)):
            with self.subTest(word=word):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for base in (0x1B08000, 0x1924000, 0x030CD000, 0x2000, 0x3000, 0x4000):
                    uc.mem_map(base, 0x1000)
                for base in (0x1B08000, 0x1924000):
                    segment = next(s for s in firmware.segments if s.virtual <= base < s.virtual+s.file_size)
                    offset = segment.offset+base-segment.virtual
                    uc.mem_write(base, firmware.data[offset:offset+0x1000])
                uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
                uc.mem_write(0x2004, struct.pack('<I', 0xFAD02000))
                controller = USBStartupControl(hcsparams_word=word)
                def read(engine, offset, size, data):
                    self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086D6)
                    return controller.read(offset, size)
                uc.mmio_map(0xFAD02000, 0x1000, read, None, None, None)
                uc.reg_write(UC_ARM_REG_SP, 0x4F00)
                uc.reg_write(UC_ARM_REG_LR, 0x4001)
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_R0+1, 0x104)
                uc.emu_start(0x1B086CB, 0x4000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), word)
                uc.mem_write(0x4F2C, struct.pack('<I', 0x3000))
                # Resume the original store/shift/store sequence immediately after its read.
                uc.emu_start(0x192421B, 0x1924224, count=20)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1924224)
                self.assertEqual(bytes(uc.mem_read(0x302C, 4)), struct.pack('<I', ports))
                self.assertEqual(bytes(uc.mem_read(0x4F1C, 4)), struct.pack('<I', word))
