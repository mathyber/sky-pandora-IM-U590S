"""Strict experimental DSP boot service and original ARM polling loop."""
from pathlib import Path
import struct
import unittest
from emulator.devices import QDSPControl, UnsupportedRegister
from emulator.firmware import Firmware


class QDSPBootTests(unittest.TestCase):
    def device(self, value=0xFFFF, image=0, physical=None):
        memory = bytearray(struct.pack('<HH', value, 0xCAFE))
        device = QDSPControl(boot_handshake=True)
        device.boot_profile = lambda: dict(image=image, physical=device.BOOT_READY_ADDRESS if physical is None else physical)
        def read(address, size):
            self.assertEqual(address, device.BOOT_READY_ADDRESS)
            return bytes(memory[:size])
        def write(address, data):
            self.assertEqual(address, device.BOOT_READY_ADDRESS)
            memory[:len(data)] = data
        device.boot_memory = read, write
        return device, memory

    def release(self, device):
        device.write(0, 4, 1)
        device.write(0x10, 4, 0x3FB)
        device.write(0, 4, 0)

    def test_only_captured_boot_word_changes_after_reset_release(self):
        device, memory = self.device()
        device.service_boot()
        self.assertEqual(memory[:2], b'\xff\xff')
        self.release(device)
        device.service_boot()
        self.assertEqual(memory, bytearray(b'\0\0\xfe\xca'))
        self.assertEqual(device.boot_events[0]['before'], 0xFFFF)
        memory[:2] = b'\x11\x22'  # Later commands are not absorbed by the boot service.
        device.service_boot()
        self.assertEqual(memory[:2], b'\x11\x22')

    def test_unknown_profile_request_and_sequence_are_rejected(self):
        for value, image, physical in ((0x1234, 0, None), (0xFFFF, 1, None),
                                       (0xFFFF, 0, 0x7020402E)):
            device, memory = self.device(value, image, physical)
            self.release(device)
            before = bytes(memory)
            with self.assertRaises(UnsupportedRegister):
                device.service_boot()
            self.assertEqual(bytes(memory), before)
        device, _ = self.device()
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 4, 0)
        device.write(0, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x10, 4, 0)

    def test_original_ready_poll_takes_success_branch(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_CPSR, UC_ARM_REG_PC, UC_ARM_REG_R0)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for base in (0x1234000, 0x12EC000, 0x05F17000, 0x70204000, 0x2000):
            uc.mem_map(base, 0x1000)
        for segment in firmware.segments:
            lo, hi = max(segment.virtual, 0x1234000), min(segment.virtual+segment.file_size, 0x1235000)
            if lo < hi:
                uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                                segment.offset+hi-segment.virtual])
        uc.mem_write(0x12ECE28, struct.pack('<I', 0xE12FFF1E))  # Only the wait service is stubbed.
        uc.mem_write(0x05F17C1C, struct.pack('<I', 0x2000))
        uc.mem_write(0x23A0, struct.pack('<I', 0x7020402C))
        uc.mem_write(0x7020402C, b'\xff\xff')
        device = QDSPControl(boot_handshake=True)
        device.boot_profile = lambda: dict(image=0, physical=0x7020402C)
        device.boot_memory = (lambda address, size: bytes(uc.mem_read(address, size)), uc.mem_write)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x12340C9, 0x12340EE, count=10000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x12340EE)  # Original timeout/error branch.
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0+4), 100)
        self.release(device)
        device.service_boot()
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x12340C9, 0x123411A, count=10000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x123411A)
