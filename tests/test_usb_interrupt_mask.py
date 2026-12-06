"""USBINTR retains enables only; it cannot invent USB status or interrupts."""
from copy import deepcopy
from pathlib import Path
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister
from emulator.usb_phy import USBInterruptMask


class USBInterruptMaskTests(unittest.TestCase):
    def test_caplength_is_explicit_byte_only_and_readonly(self):
        controller = USBStartupControl(caplength_byte=0x40)
        self.assertEqual(controller.read(0x100, 1), 0x40)
        for offset, size in ((0x100, 4), (0x102, 2), (0x104, 4)):
            with self.assertRaises(UnsupportedRegister):
                controller.read(offset, size)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x100, 1, 0x40)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x100, 1)
        for byte in (0, 1, 0x41, 0x100):
            with self.assertRaises(ValueError):
                USBStartupControl(caplength_byte=byte)

    def test_write_then_readback_without_reset_or_event_generation(self):
        mask = USBInterruptMask()
        with self.assertRaises(UnsupportedRegister):
            mask.read()
        for word in (4, 0x1C7, 0):
            mask.write(word)
            self.assertEqual(mask.read(), word)
        self.assertFalse(mask.state()['irq_delivery_modeled'])
        self.assertFalse(mask.state()['events_generated'])
        before = deepcopy(mask.state())
        for word in (-1, 0x200, 0xFFFFFFFF):
            with self.assertRaises(UnsupportedRegister):
                mask.write(word)
        self.assertEqual(mask.state(), before)
        controller = USBStartupControl(interrupt_mask=True)
        controller.write(0x148, 4, 4)
        self.assertEqual(controller.read(0x148, 4), 4)
        for offset, size in ((0x148, 2), (0x144, 4)):
            with self.assertRaises(UnsupportedRegister):
                controller.read(offset, size)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().write(0x148, 4, 4)
        controller = USBStartupControl(interrupt_mask=True, controller_reset=True)
        controller.write(0x148, 4, 4)
        controller.write(0x140, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x148, 4)  # Reset invalidates stale readback; no reset value invented.
        controller.write(0x148, 4, 0x1C7)
        self.assertEqual(controller.read(0x148, 4), 0x1C7)

    def test_original_hal_enables_and_reads_interrupt_mask(self):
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
        controller = USBStartupControl(interrupt_mask=True)
        def read(engine, offset, size, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086D6)
            return controller.read(offset, size)
        def write(engine, offset, size, value, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B0870C)
            controller.write(offset, size, value)
        uc.mmio_map(0xFAD02000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        for entry in (0x1B086FE, 0x1B086CA):
            uc.reg_write(UC_ARM_REG_LR, 0x4001)
            for index, value in enumerate((0, 0x148, 4)):
                uc.reg_write(UC_ARM_REG_R0+index, value)
            uc.emu_start(entry | 1, 0x4000, count=100)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 4)
        self.assertEqual(controller.interrupt_mask.writes, [4])
        # Reuse the unchanged byte HAL to discover the operational-register offset.
        controller = USBStartupControl(caplength_byte=0x40)
        uc.mem_unmap(0xFAD02000, 0x1000)
        def read_byte(engine, offset, size, data):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086B6)
            return controller.read(offset, size)
        uc.mmio_map(0xFAD02000, 0x1000, read_byte, None, None, None)
        uc.reg_write(UC_ARM_REG_LR, 0x4001)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R0+1, 0x100)
        uc.emu_start(0x1B086AB, 0x4000, count=100)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x40)
        self.assertEqual(controller.caplength_reads, 1)
