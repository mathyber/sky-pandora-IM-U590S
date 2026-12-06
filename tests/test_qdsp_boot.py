"""Strict experimental DSP boot service and original ARM polling loop."""
from pathlib import Path
import struct
import unittest
from emulator.devices import QDSPControl, UnsupportedRegister
from emulator.firmware import Firmware


class QDSPBootTests(unittest.TestCase):
    def test_arm_shadow_writes_are_passive_and_site_restricted(self):
        device = QDSPControl(boot_handshake=True)
        device.write_arm_control(0xA38, 4, 0x1001, 0xC030EA)
        device.write_arm_control(0xA3C, 4, 0, 0xC0310C)
        self.assertEqual([x['value'] for x in device.arm_control_writes], [0x1001, 0])
        self.assertFalse(device.boot_pending)
        self.assertFalse(device.state()['arm_control_effects_modeled'])
        for offset, size, pc in ((0xA38, 2, 0xC030EA), (0xA40, 4, 0xC030EA),
                                  (0xA38, 4, 0xC0310C)):
            with self.assertRaises(UnsupportedRegister):
                device.write_arm_control(offset, size, 0, pc)
        with self.assertRaises(UnsupportedRegister):
            QDSPControl().write_arm_control(0xA38, 4, 0x1001, 0xC030EA)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA38, 4)

    def test_vocoder_clock_disable_site_shares_the_a38_shadow(self):
        device = QDSPControl(boot_handshake=True)
        device.write_arm_control(0xA38, 4, 0x1001, 0x8E503E)  # voc_state_disable_clocks
        self.assertEqual(device.arm_control_writes[-1]['pc'], 0x8E503E)
        with self.assertRaises(UnsupportedRegister):
            device.write_arm_control(0xA3C, 4, 0, 0x8E503E)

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

    def test_original_arm_control_helper_preserves_shadow_bits(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_CPSR, UC_ARM_REG_PC,
                                       UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for base in (0xC03000, 0xCAE000, 0x05F13000, 0x05997000, 0xFAD00000, 0x2000, 0x4000):
            uc.mem_map(base, 0x1000)
        segment = next(s for s in firmware.segments if s.virtual <= 0xC03000 < s.virtual+s.file_size)
        offset = segment.offset+0xC03000-segment.virtual
        uc.mem_write(0xC03000, firmware.data[offset:offset+0x1000])
        # Only IRQ critical-section veneers are stubbed; register logic is original.
        for address in (0xCAE344, 0xCAE354):
            uc.mem_write(address, struct.pack('<II', 0xE3A00000, 0xE12FFF1E))
        uc.mem_write(0x05997CB0, struct.pack('<I', 0x2000))
        uc.mem_write(0x22BC, struct.pack('<II', 0x20, 0xF))
        device = QDSPControl(boot_handshake=True)
        def capture(engine, access, address, size, value, data):
            if 0xFAD00A38 <= address <= 0xFAD00A3C:
                device.write_arm_control(address-0xFAD00000, size, value,
                                         engine.reg_read(UC_ARM_REG_PC))
        uc.hook_add(UC_HOOK_MEM_WRITE, capture)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        uc.reg_write(UC_ARM_REG_LR, 0xC03119)
        uc.reg_write(UC_ARM_REG_R0, 1)
        uc.emu_start(0xC030C5, 0xC03118, count=1000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0xC03118)
        self.assertEqual([x['value'] for x in device.arm_control_writes], [0x1021, 0xB])
        self.assertEqual(bytes(uc.mem_read(0x22BC, 8)), struct.pack('<II', 0x1021, 0xB))
