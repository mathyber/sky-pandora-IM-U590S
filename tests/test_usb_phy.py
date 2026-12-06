"""Bounded PHY read protocol and original firmware command/poll/data path."""
from pathlib import Path
from copy import deepcopy
import struct
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister
from emulator.firmware import Firmware


class USBPHYReadTests(unittest.TestCase):
    def test_controller_reset_is_explicit_and_unarmed_reads_remain_unknown(self):
        device = USBStartupControl(controller_reset=True, phy_function_control=0x41)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x140, 4)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().write(0x140, 4, 2)
        device.write(0x140, 4, 2)
        before = deepcopy(device.state())
        with self.assertRaises(UnsupportedRegister):
            device.write(0x140, 4, 2)
        self.assertEqual(device.state(), before)
        self.assertEqual([device.read(0x140, 4) for _ in range(3)], [2, 0, 0])
        self.assertEqual(device.function_control.value, 0x41)
        self.assertEqual(device.reset_write_count, 1)
        for offset, size, value in ((0x140, 2, 2), (0x140, 4, 1), (0x144, 4, 2)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)

    def test_original_controller_reset_polls_busy_then_returns_after_completion(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        pages = (0x1830000, 0x197E000, 0x1981000, 0x1B08000)
        for base in (*pages, 0x030CD000, 0x2000, 0x4000):
            uc.mem_map(base, 0x1000)
        for base in pages:
            segment = next(s for s in firmware.segments if s.virtual <= base < s.virtual+s.file_size)
            offset = segment.offset+base-segment.virtual
            uc.mem_write(base, firmware.data[offset:offset+0x1000])
        uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
        uc.mem_write(0x2004, struct.pack('<I', 0xFAD02000))
        uc.mem_write(0x1981B88, struct.pack('<I', 0xE12FFF1E))  # Only elapsed-time delay.
        device = USBStartupControl(controller_reset=True, phy_function_control=0x41)
        values = []
        def read(engine, offset, size, user):
            self.assertIn(engine.reg_read(UC_ARM_REG_PC), (0x1B0871E, 0x1B086D6))
            value = device.read(offset, size)
            values.append(value)
            return value
        def write(engine, offset, size, value, user):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B0870C)
            device.write(offset, size, value)
        uc.mmio_map(0xFAD02000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        uc.reg_write(UC_ARM_REG_LR, 0x4001)
        uc.emu_start(0x1830A35, 0x4000, count=2000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
        self.assertEqual(values, [2, 0])
        self.assertEqual(device.reset_write_count, 1)
        self.assertEqual(device.function_control.value, 0x41)
        # A later library uses the ordinary HAL reader for the same reset word.
        from unicorn.arm_const import UC_ARM_REG_R0
        uc.reg_write(UC_ARM_REG_LR, 0x4001)
        for index, value in enumerate((0, 0x140, 2)):
            uc.reg_write(UC_ARM_REG_R0+index, value)
        uc.emu_start(0x1B086FF, 0x4000, count=100)
        for expected in (2, 0):
            uc.reg_write(UC_ARM_REG_LR, 0x4001)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R0+1, 0x140)
            uc.emu_start(0x1B086CB, 0x4000, count=100)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), expected)
        self.assertEqual(device.reset_write_count, 2)
        self.assertEqual(values, [2, 0, 2, 0])

    def test_function_control_aliases_share_state_and_apply_write_set_clear(self):
        device = USBStartupControl(phy_function_control=0x41)
        for address in (4, 5, 6):
            device.write(0x170, 4, 0x40000000 | address << 16)
            self.assertEqual((device.read(0x170, 4) >> 8) & 0xFF, 0x41)
        for address, data, expected in ((6, 0x41, 0), (5, 0x44, 0x44), (4, 1, 1), (6, 1, 0)):
            device.write(0x170, 4, 0x60000000 | address << 16 | data)
            self.assertFalse(device.read(0x170, 4) & 0x40000000)
            for alias in (4, 5, 6):
                device.write(0x170, 4, 0x40000000 | alias << 16)
                self.assertEqual((device.read(0x170, 4) >> 8) & 0xFF, expected)
        self.assertEqual(device.function_control.initial_value, 0x41)
        before = deepcopy(device.state())
        for command in (0x60040020, 0x60050020, 0x60150001, 0x61060001):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x170, 4, command)
        self.assertEqual(device.state(), before)
        for initial in (-1, 0x20, 0x80):
            with self.assertRaises(ValueError):
                USBStartupControl(phy_function_control=initial)
        with self.assertRaises(ValueError):
            USBStartupControl(phy_registers={6: 0}, phy_function_control=0x41)

    def test_original_phy_suspend_sequence_reads_alias_and_clears_function_control(self):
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
        code_pages = (0x1830000, 0x1981000, 0x238000, 0x249000, 0x1B08000)
        for base in (*code_pages, 0x030CD000, 0x2000, 0x3000, 0x4000):
            uc.mem_map(base, 0x1000)
        for base in code_pages:
            segment = next(s for s in firmware.segments if s.virtual <= base < s.virtual+s.file_size)
            offset = segment.offset+base-segment.virtual
            uc.mem_write(base, firmware.data[offset:offset+0x1000])
        uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
        uc.mem_write(0x2000, struct.pack('<II', 0x3500, 0xFAD02000))
        uc.mem_write(0x200C, struct.pack('<IB', 0x3000, 1))
        uc.mem_write(0x3508, struct.pack('<II', 0x238187, 0x23821F))
        uc.mem_write(0x1830A18, bytes.fromhex('7047'))  # Isolate only elapsed-time delay.
        device = USBStartupControl(phy_registers={0x15: 0}, phy_function_control=0x41)
        def read(engine, offset, size, user):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B086D6)
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1B0870C)
            device.write(offset, size, value)
        uc.mmio_map(0xFAD02000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        uc.reg_write(UC_ARM_REG_LR, 0x4001)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R0+1, 0)
        uc.emu_start(0x183051D, 0x4000, count=5000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x4000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 1)
        self.assertEqual([x['command'] for x in device.viewport_events],
                         [0x40150000, 0x40060000, 0x60060041])
        self.assertEqual(device.function_control.value, 0)
        self.assertEqual(device.viewport_reads, 5)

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
