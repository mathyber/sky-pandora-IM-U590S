"""OTGSC field semantics and original firmware HAL accesses."""
from copy import deepcopy
from pathlib import Path
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister
from emulator.usb_phy import USBOTGStatus


class USBOTGTests(unittest.TestCase):
    def test_readonly_inputs_w1c_flags_and_enable_fields_are_separate(self):
        device = USBOTGStatus(0x01051120)
        self.assertEqual(device.read(), 0x01051120)
        device.write(0x10010008)  # Ack IDIS only, replace control and enable fields.
        self.assertEqual(device.read(), 0x10041108)
        device.write(0)  # Zero cannot clear W1C status or overwrite input bits.
        self.assertEqual(device.read(), 0x00041100)
        device.write(0x00040000)
        self.assertEqual(device.read(), 0x1100)
        before = deepcopy(device.state())
        with self.assertRaises(UnsupportedRegister):
            device.write(0x80000000)
        self.assertEqual(device.state(), before)
        for value in (None, -1, 0x8000, 0x800000, 0x100000000):
            with self.assertRaises(ValueError):
                USBOTGStatus(value)

    def test_static_inputs_and_enables_do_not_create_interrupt_events(self):
        device = USBOTGStatus(0x1120)
        device.write(0x7F001120)
        self.assertEqual([device.read() for _ in range(3)], [0x7F001120]*3)
        self.assertEqual(device.status, 0)
        self.assertFalse(device.state()['irq_delivery_modeled'])
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x1A4, 4)
        controller = USBStartupControl(otgsc_word=0x1120)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x1A4, 2)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x1A8, 4)

    def test_original_hal_reads_and_updates_otgsc(self):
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
        controller = USBStartupControl(otgsc_word=0x1120)
        def read(engine, offset, size, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086D6)
            return controller.read(offset, size)
        def write(engine, offset, size, value, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B0870C)
            controller.write(offset, size, value)
        uc.mmio_map(0xFAD02000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        def call(entry, value=None):
            uc.reg_write(UC_ARM_REG_LR, 0x4001)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R0+1, 0x1A4)
            if value is not None:
                uc.reg_write(UC_ARM_REG_R0+2, value)
            uc.emu_start(entry | 1, 0x4000, count=100)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
        call(0x1B086CA)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x1120)
        call(0x1B086FE, 0x01001128)
        call(0x1B086CA)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x01001128)
        self.assertEqual(controller.otgsc.status, 0)
