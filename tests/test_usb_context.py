"""Original firmware chip dispatch and USB base setup; no USB status invented."""
from pathlib import Path
import struct
import unittest

from emulator.firmware import Firmware
from emulator.devices import USBStartupControl, UnsupportedRegister


class USBContextTests(unittest.TestCase):
    def test_phy_a68_requires_explicit_bits_and_verified_access_sites(self):
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read_phy_control(0xA68, 4, 0x183071E)
        for bits in (-1, 32):
            with self.assertRaises(ValueError):
                USBStartupControl(bits)
        device = USBStartupControl(0x15)
        self.assertEqual(device.read_phy_control(0xA68, 4, 0x183071E), 0x15)
        for offset, size, pc in ((0xA64, 4, 0x183071E), (0xA68, 2, 0x183071E),
                                  (0xA68, 4, 0x1830724)):
            with self.assertRaises(UnsupportedRegister):
                device.read_phy_control(offset, size, pc)
        with self.assertRaises(UnsupportedRegister):
            device.write_phy_control(0xA68, 4, 0x20, 0x1830724)
        with self.assertRaises(UnsupportedRegister):
            device.write_phy_control(0xA68, 4, 0, 0x183071E)
        self.assertEqual(device.state()['phy_a68']['writes'], [])

    def test_original_phy_a68_update_preserves_seed_and_discards_upper_bits(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_PC, UC_ARM_REG_R0
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        segment = next(s for s in firmware.segments if s.virtual <= 0x183071E < s.virtual+s.file_size)
        offset = segment.offset+0x183071E-segment.virtual
        code = firmware.data[offset:offset+8]
        for bits in range(32):
            for modeled in (False, True):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(0x1830000, 0x1000)
                uc.mem_write(0x183071E, code)
                device = USBStartupControl(bits)
                if modeled:
                    uc.mmio_map(0xFAD00000, 0x1000,
                        lambda engine, offset, size, data: device.read_phy_control(offset, size, engine.reg_read(UC_ARM_REG_PC)), None,
                        lambda engine, offset, size, value, data: device.write_phy_control(offset, size, value, engine.reg_read(UC_ARM_REG_PC)), None)
                else:
                    uc.mem_map(0xFAD00000, 0x1000)
                    uc.mem_write(0xFAD00A68, struct.pack('<I', 0xFFFFFFE0 | bits))
                uc.reg_write(UC_ARM_REG_R0+1, 0xFAD00A40)
                uc.emu_start(0x183071F, 0x1830726, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0+2), bits)
                if modeled:
                    self.assertEqual(device.phy_a68_writes, [bits])
                    self.assertEqual(device.phy_a68_reads, 1)
                else:
                    self.assertEqual(bytes(uc.mem_read(0xFAD00A68, 4)), struct.pack('<I', bits))

    def test_usb_startup_accepts_only_captured_word_and_keeps_reads_unknown(self):
        device = USBStartupControl()
        device.write(0x184, 4, 0x80000000)
        self.assertEqual(device.write_count, 1)
        self.assertFalse(device.state()['usb_execution_modeled'])
        for offset, size, value in ((0x188, 4, 0x80000000), (0x184, 2, 0), (0x184, 4, 0)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x184, 4)
        self.assertEqual(device.write_count, 1)

    def test_original_hal_write32_reaches_usb_model(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_SP, UC_ARM_REG_R0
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
        device = USBStartupControl()
        uc.mmio_map(0xFAD02000, 0x1000, None, None,
                    lambda engine, offset, size, value, data: device.write(offset, size, value), None)
        uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
        for index, value in enumerate((0, 0x184, 0x80000000)):
            uc.reg_write(UC_ARM_REG_R0+index, value)
        uc.emu_start(0x1B086FF, 0x1B0870E, count=100)
        self.assertEqual(device.writes, [dict(offset=0x184, value=0x80000000)])
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0+2), 0x80000000)

    def test_revision_selects_original_chip_name_and_usb_bases(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_SP, UC_ARM_REG_R0
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        def original(address, size):
            segment = next(s for s in firmware.segments
                           if s.virtual <= address < address+size <= s.virtual+s.file_size)
            offset = segment.offset+address-segment.virtual
            return firmware.data[offset:offset+size]
        # Both chip-name API and USB dispatcher use the very same original getter.
        self.assertEqual(struct.unpack('<I', original(0x249A3C, 4))[0], 0x2DE7465)
        self.assertEqual(struct.unpack('<I', original(0x22925EC, 4))[0], 0x2DE7465)
        for revision, chip, name, bases in (
                (0x100C00E1, 10, b'MSM6280', []),
                (0x101C00E1, 11, b'MSM6290', [0xFAD02000, 0xFAD03000])):
            with self.subTest(revision=hex(revision)):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for base in (0x212A000, 0x2292000, 0x2DE7000, 0x030CD000,
                             0x030F1000, 0x030F2000, 0xFAD00000, 0x04632000, 0x2000, 0x4000):
                    uc.mem_map(base, 0x1000)
                for base in (0x212A000, 0x2292000, 0x2DE7000):
                    uc.mem_write(base, original(base, 0x1000))
                uc.mem_write(0x030CDC38, struct.pack('<I', 0x2000))
                uc.mem_write(0x030F1FFC, original(0x030F1FFC, 12))
                uc.mem_write(0xFAD00A40, struct.pack('<I', revision))
                uc.reg_write(UC_ARM_REG_SP, 0x4FF0)
                # Isolate dispatch/base setup: only vtable construction callback is stubbed.
                uc.mem_write(0x22925FC, struct.pack('<I', 0xE12FFF1E))
                # Run complete original getter through its ordinary BX LR.
                from unicorn.arm_const import UC_ARM_REG_LR
                uc.reg_write(UC_ARM_REG_LR, 0x4001)
                uc.emu_start(0x2DE7465, 0x4000, count=200)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), chip)
                pointer = struct.unpack('<I', original(0x030F2BC8+chip*12, 4))[0]
                self.assertEqual(original(pointer, len(name)+1), name+b'\0')
                uc.emu_start(0x212ACB9, 0x212ACD8, count=2000)
                count = bytes(uc.mem_read(0x030CDC3C, 1))[0]
                self.assertEqual(count, len(bases))
                self.assertEqual([struct.unpack('<I', uc.mem_read(0x2004+i*20, 4))[0]
                                  for i in range(count)], bases)
                if not bases:
                    self.assertEqual(bytes(uc.mem_read(0x2004, 4)), b'\0'*4)
