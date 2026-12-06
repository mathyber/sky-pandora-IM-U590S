"""SDCC initialization checked against the original firmware HAL."""
from pathlib import Path
import struct
import unittest

from emulator.devices import SDCCController, UnsupportedRegister
from emulator.firmware import Firmware


class SDCCTests(unittest.TestCase):
    def test_control_readback_clear_and_strict_unmodeled_operations(self):
        device = SDCCController()
        device.write(4, 4, 0x1234)
        self.assertEqual(device.read(4, 4), 0x1234)
        device.status = 0x44
        device.write(0x38, 4, 4)
        self.assertEqual(device.read(0x34, 4), 0x40)
        for offset, size in ((0x14, 4), (0x80, 4), (4, 2)):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, size)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x0C, 4, 0x400)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x2C, 4, 1)

    def test_original_hal_initializes_primary_controller(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        ranges = ((0x11A2000, 0x2000), (0x1B08000, 0x1000), (0x22C0000, 0x1000))
        for base, size in (*ranges, (0x4634000, 0x1000), (0x12EC000, 0x1000), (0x70000000, 0x20000)):
            uc.mem_map(base, size)
        for segment in firmware.segments:
            for base, size in ranges:
                lo, hi = max(segment.virtual, base), min(segment.virtual+segment.file_size, base+size)
                if lo < hi:
                    uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                                    segment.offset+hi-segment.virtual])
        # Substitute only the HAL's interrupt-lock service: return 1, so no unlock is needed.
        uc.mem_write(0x12EC214, struct.pack('<2I', 0xE3A00001, 0xE12FFF1E))
        device = SDCCController()
        uc.mmio_map(0xF9B00000, 0x1000,
                    lambda machine, offset, size, context: device.read(offset, size), None,
                    lambda machine, offset, size, value, context: device.write(offset, size, value), None)

        def call(entry):
            for reg, value in ((UC_ARM_REG_R0, 0), (UC_ARM_REG_R1, 0x70000100),
                               (UC_ARM_REG_SP, 0x7000FFF0), (UC_ARM_REG_LR, 0x70011001),
                               (UC_ARM_REG_CPSR, 0xD3)):
                uc.reg_write(reg, value)
            uc.emu_start(entry | 1, 0x70011000, count=10000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)

        call(0x1B08B50)  # Original register-address-table initializer.
        call(0x11A2EB8)  # Original HAL_sdcc_Init.
        self.assertEqual([(x['offset'], x['value']) for x in device.writes],
                         [(0x0C, 0), (0x2C, 0), (0x38, 0x18007FF), (4, 0),
                          (0x38, 0x400000), (0x3C, 0), (0x40, 0)])


class SDCCNoCardTests(unittest.TestCase):
    def test_response_command_times_out_and_clear_acknowledges(self):
        from emulator.devices import SDCCController
        sdcc = SDCCController(no_card=True)
        sdcc.write(0x08, 4, 0x80000C08)
        sdcc.write(0x0C, 4, 0x474)  # Captured CMD52 I/O abort reset with short response.
        self.assertEqual(sdcc.read(0x34, 4), 0x04)
        sdcc.write(0x38, 4, 0x04)
        self.assertEqual(sdcc.read(0x34, 4), 0)
        sdcc.write(0x0C, 4, 0x400)  # CMD0, no response: command sent.
        self.assertEqual(sdcc.read(0x34, 4), 0x80)
        self.assertEqual([c['result'] for c in sdcc.state()['commands']], ['timeout', 'sent'])
        self.assertEqual(sdcc.state()['commands'][0]['index'], 52)

    def test_unmodeled_command_modes_still_stop(self):
        from emulator.devices import SDCCController, UnsupportedRegister
        with self.assertRaises(UnsupportedRegister):
            SDCCController().write(0x0C, 4, 0x474)
        sdcc = SDCCController(no_card=True)
        for value in (0x574, 0x674, 0x1474):  # Interrupt/pending modes and unknown bits.
            with self.assertRaises(UnsupportedRegister):
                sdcc.write(0x0C, 4, value)
        self.assertEqual(sdcc.status, 0)
