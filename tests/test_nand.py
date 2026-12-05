"""Sparse NAND addressing and checks against the firmware's own MIBIB reader."""
from pathlib import Path
import struct
import unittest

from emulator.devices import NANDController, NANDStatus, UnsupportedRegister
from emulator.firmware import Firmware
from emulator.nand import SparseNAND, reconstruct_mibib, crc32_mibib, load_pdl_payloads


class NANDTests(unittest.TestCase):
    def test_backing_regions_program_and_erase_use_copy_on_write(self):
        source = b'\xf0'*(128*1024)+b'\xaa'*2048
        image = SparseNAND(regions=[(128*1024, source)])
        self.assertEqual(image.read_sector(64, 0), b'\xf0'*512+b'\xff'*16)
        image.program_sector(64, 0, b'\x0f'*512+b'\xff'*16)
        self.assertEqual(image.read_sector(64, 0), b'\0'*512+b'\xff'*16)
        self.assertEqual(source[:512], b'\xf0'*512)
        image.erase_block(1)
        self.assertEqual(image.read_page(64), image.erased_page)
        self.assertEqual(image.read_page(127), image.erased_page)
        self.assertEqual(image.read_page(128)[:2048], b'\xaa'*2048)
        image.program_sector(64, 1, b'\x55'*512+b'\xff'*16)
        self.assertEqual(image.read_sector(64, 0), b'\xff'*528)
        self.assertEqual(image.read_sector(64, 1), b'\x55'*512+b'\xff'*16)
        for regions in ([(1, b'\0'*2048)], [(0, b'\0'*2048), (0, b'\0'*2048)]):
            with self.assertRaises(ValueError):
                SparseNAND(regions=regions)

    def test_program_readback_and_erase_preserve_other_blocks(self):
        image = SparseNAND({0: b'\x11'*2112})
        controller = NANDController(NANDStatus(), image=image)
        page = 64
        controller.write(0x300, 4, page << 9)
        for sector in range(4):
            for offset in range(0, 528, 4):
                controller.write(offset, 4, 0xA0A0A0A0+sector*0x01010101)
            controller.write(0x304, 4, 3)
        controller.write(0x304, 4, 6)
        self.assertEqual(controller.read(0x308, 4), 0)
        controller.write(0x300, 4, page << 9)
        for sector in range(4):
            controller.write(0x304, 4, 1)
            expected = 0xA0A0A0A0+sector*0x01010101
            self.assertEqual(controller.read(0, 4), expected)
            self.assertEqual(controller.read(512, 4), expected)
        # Reprogramming ones cannot restore zeros, including in OOB.
        controller.write(0x300, 4, page << 9)
        for offset in range(0, 528, 4):
            controller.write(offset, 4, 0xFFFFFFFF)
        controller.write(0x304, 4, 3)
        self.assertEqual(image.read_sector(page, 0), b'\xa0'*528)
        controller.write(0x300, 4, page << 9)
        controller.write(0x304, 4, 4)
        self.assertEqual(controller.status.pending & 3, 3)
        controller.status.clear(3)
        self.assertEqual(controller.status.pending & 3, 0)
        self.assertEqual(image.read_page(page), image.erased_page)
        self.assertEqual(image.read_page(0), b'\x11'*2112)
        self.assertEqual((controller.program_count, controller.erase_count), (5, 1))

    def test_mutation_rejects_missing_data_and_invalid_erase_address(self):
        controller = NANDController(NANDStatus(), image=SparseNAND())
        controller.write(0x300, 4, 0)
        controller.write(0, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 3)
        controller.write(0x300, 4, 1 << 9)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 4)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 8)

    def test_data_only_program_does_not_invent_ecc_bytes(self):
        image = SparseNAND()
        controller = NANDController(NANDStatus(), image=image)
        controller.write(0x300, 4, 0)
        for offset in range(0, 512, 4):
            controller.write(offset, 4, 0x12345678)
        controller.write(0x304, 4, 3)
        self.assertEqual(image.read_sector(0, 0), b'\x78\x56\x34\x12'*128 + b'\xff'*16)
        self.assertEqual(controller.first_programs[0]['spare_bytes_written'], 0)

    def test_controller_reads_four_sectors_and_separate_spare_words(self):
        data = b''.join(bytes([i])*512 for i in range(4))
        oob = bytes(range(64))
        image = SparseNAND({7: data+oob})
        controller = NANDController(NANDStatus(), image=image)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0, 4)
        controller.write(0x300, 4, 7 << 9)
        for i in range(4):
            controller.write(0x304, 4, 1)
            self.assertEqual(controller.read(0, 4), int.from_bytes(bytes([i])*4, 'little'))
            self.assertEqual(controller.read(512, 4), int.from_bytes(oob[i*16:i*16+4], 'little'))
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 1)
        controller.write(0x300, 4, (7 << 9)+2)
        controller.write(0x304, 4, 2)
        self.assertEqual(controller.read(0x324, 4), 0x0504)
        controller.write(0x300, 4, 8 << 9)
        controller.write(0x304, 4, 1)
        self.assertEqual(controller.read(0, 4), 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 3)
        controller.write(0x300, 4, (7 << 9)+1)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x304, 4, 1)

    def test_sparse_geometry_validation(self):
        with self.assertRaises(ValueError):
            SparseNAND({0: b'bad'})
        with self.assertRaises(ValueError):
            SparseNAND().read_page(4096*64)
        with self.assertRaises(ValueError):
            SparseNAND().read_oob_word(0, 32)


class FirmwareMIBIBTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL required')
        cls.firmware = Firmware(paths[0])
        if cls.firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            raise unittest.SkipTest('Different firmware')
        cls.image = reconstruct_mibib(cls.firmware)

    def test_pdl_resources_replace_erased_header_without_overwriting_mibib(self):
        image = load_pdl_payloads(self.image, self.firmware)
        self.assertEqual(len(image.regions), 8)
        self.assertFalse(image.state()['absent_pages_assumed_erased'])
        self.assertEqual(len(image.state()['backing_regions']), 8)
        self.assertEqual(image.read_page(0), self.image.read_page(0))
        header = image.read_page(0x9654)
        self.assertEqual(image.read_page(0x9640)[:8], b'$$HASH$$')
        self.assertEqual(image.read_page(0x9653)[:8], b'&&HASH&&')
        self.assertEqual(struct.unpack_from('<I', header)[0], 0x092DC000)
        table_page = 0x9654+(0x092DC000 >> 11)
        resource_count = struct.unpack_from('<I', image.read_page(table_page), 12)[0]
        self.assertEqual(resource_count, 2667)
        self.assertEqual(resource_count*4, 10668)
        self.assertEqual(self.image.read_page(table_page)[:16], b'\xff'*16)
        self.assertEqual(image.read_page(0x8BD*64), image.erased_page)
        self.assertNotIn('CONFIG', [x['name'] for x in image.metadata['pdl_payloads']])

    def machine(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import UC_CPU_ARM_926
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        ranges = ((0x210000, 0x20000), (0x252C000, 0x3000), (0xF80000, 0x1000), (0x2B2D000, 0x1000), (0x18D3000, 0x2000))
        for base, size in ranges:
            uc.mem_map(base, size)
        uc.mem_map(0x05684000, 0x3000)
        uc.mem_map(0x70000000, 0x20000)
        for segment in self.firmware.segments:
            for base, size in ranges:
                lo, hi = max(segment.virtual, base), min(segment.virtual+segment.file_size, base+size)
                if lo < hi:
                    uc.mem_write(lo, self.firmware.data[segment.offset+lo-segment.virtual:
                                                        segment.offset+hi-segment.virtual])
        return uc

    def test_crc_matches_original_code_with_chained_seed(self):
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        uc = self.machine()
        for seed in (0, 0x12345678):
            data = self.image.read_page(0)[:2048]
            uc.mem_write(0x70002000, data)
            for reg, value in ((UC_ARM_REG_R0, 0x70002000), (UC_ARM_REG_R1, len(data)*8),
                               (UC_ARM_REG_R2, seed), (UC_ARM_REG_SP, 0x7000FFF0),
                               (UC_ARM_REG_LR, 0x70011001), (UC_ARM_REG_CPSR, 0xD3)):
                uc.reg_write(reg, value)
            uc.emu_start(0x212015, 0x70011000, count=1000000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), crc32_mibib(data, seed))

    def test_original_write_erase_wait_consumes_completion_flags(self):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR,
                                       UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        uc = self.machine()
        uc.mem_map(0xFAD00000, 0x1000)
        controller = NANDController(NANDStatus(), image=SparseNAND())
        controller.write(0x300, 4, 64 << 9)
        controller.write(0x304, 4, 4)

        def read_status(machine, access, address, size, value, context):
            machine.mem_write(address, controller.status.read(size).to_bytes(size, 'little'))

        def clear_status(machine, access, address, size, value, context):
            controller.status.clear(value)

        uc.hook_add(UC_HOOK_MEM_READ, read_status, begin=0xFAD00488, end=0xFAD00488)
        uc.hook_add(UC_HOOK_MEM_WRITE, clear_status, begin=0xFAD00414, end=0xFAD00414)
        # A command wait must leave the separate mutation-completion flag intact.
        for entry, remaining in ((0x21A53F, 1), (0x21A465, 0)):
            for reg, value in ((UC_ARM_REG_R0, 8), (UC_ARM_REG_SP, 0x7000FFF0),
                               (UC_ARM_REG_LR, 0x70011001), (UC_ARM_REG_CPSR, 0xD3)):
                uc.reg_write(reg, value)
            uc.emu_start(entry, 0x70011000, count=1000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)
            self.assertEqual(controller.status.pending, remaining)
        self.assertEqual(controller.status.clears[-1], 3)

    def validate(self, image, block):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        uc = self.machine()
        for i, (offset, value) in enumerate(((0x10, 64), (0x14, 2048), (0x24, 0))):
            address = 0x70010000+i*16
            uc.mem_write(address, struct.pack('<3I', 0xE59F0000, 0xE12FFF1E, value))
            uc.mem_write(0x70000000+offset, struct.pack('<I', address))
        for offset, address in ((0x38, 0x70010100), (0x3C, 0x70010110)):
            uc.mem_write(address, struct.pack('<I', 0xE12FFF1E))
            uc.mem_write(0x70000000+offset, struct.pack('<I', address))

        def callback(machine, address, size, context):
            if address not in (0x70010100, 0x70010110):
                return
            data = image.read_page(machine.reg_read(UC_ARM_REG_R1))
            if address == 0x70010100:
                machine.mem_write(machine.reg_read(UC_ARM_REG_R2), data)
                machine.reg_write(UC_ARM_REG_R0, 0)
            else:
                machine.reg_write(UC_ARM_REG_R0, int(data == image.erased_page))

        uc.hook_add(UC_HOOK_CODE, callback, begin=0x70010100, end=0x70010110)
        for reg, value in ((UC_ARM_REG_R0, 0x70000000), (UC_ARM_REG_R1, block),
                           (UC_ARM_REG_R2, 0x70003000), (UC_ARM_REG_SP, 0x7000FFF0),
                           (UC_ARM_REG_LR, 0x70011001), (UC_ARM_REG_CPSR, 0xD3)):
            uc.reg_write(reg, value)
        uc.emu_start(0x21B9AB, 0x70011000, count=1000000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)
        return uc.reg_read(UC_ARM_REG_R0), int.from_bytes(uc.mem_read(0x70003000, 4), 'little')

    def test_original_mibib_reader_accepts_copies_and_rejects_bad_crc(self):
        self.assertEqual(self.validate(self.image, 0), (1, 1))
        self.assertEqual(self.validate(self.image, 1), (1, 2))
        pages = dict(self.image.pages)
        damaged = bytearray(pages[1])
        damaged[100] ^= 1
        pages[1] = bytes(damaged)
        self.assertEqual(self.validate(SparseNAND(pages), 0)[0], 0)
        self.assertEqual(self.validate(self.image, 2)[0], 0)
        efs = next(p for p in self.image.metadata['partitions'] if p['name'] == '0:EFS2')
        self.assertEqual((efs['start_block'], efs['length_blocks']), (0x8BD, 0xFFFFFFFF))
