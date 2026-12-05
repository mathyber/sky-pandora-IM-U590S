"""Sparse, explicitly reconstructed NAND; never a substitute for a device dump."""
import struct


class SparseNAND:
    BLOCKS, PAGES_PER_BLOCK, PAGE_SIZE, OOB_SIZE = 4096, 64, 2048, 64

    def __init__(self, pages=None, metadata=None, regions=()):
        self.pages = dict(pages or {})
        self.metadata = dict(metadata or {})
        for page, data in self.pages.items():
            if not 0 <= page < self.BLOCKS * self.PAGES_PER_BLOCK:
                raise ValueError('NAND page outside device')
            if len(data) != self.PAGE_SIZE + self.OOB_SIZE:
                raise ValueError('NAND page must include 2048 data and 64 spare bytes')
        self.erased_page = b'\xff' * (self.PAGE_SIZE + self.OOB_SIZE)
        self.regions = sorted(((start, memoryview(data)) for start, data in regions), key=lambda region: region[0])
        previous_end = 0
        for start, data in self.regions:
            if (start % self.PAGE_SIZE or len(data) % self.PAGE_SIZE or not len(data)
                    or start < previous_end or start+len(data) > self.BLOCKS*self.PAGES_PER_BLOCK*self.PAGE_SIZE):
                raise ValueError('NAND backing regions must be page aligned, disjoint and inside device')
            previous_end = start+len(data)
        self.erased_blocks = set()

    def read_page(self, page):
        if not 0 <= page < self.BLOCKS * self.PAGES_PER_BLOCK:
            raise ValueError('NAND page outside device')
        if page in self.pages:
            return self.pages[page]
        if page // self.PAGES_PER_BLOCK not in self.erased_blocks:
            address = page*self.PAGE_SIZE
            for start, data in self.regions:
                if start <= address < start+len(data):
                    offset = address-start
                    return bytes(data[offset:offset+self.PAGE_SIZE])+b'\xff'*self.OOB_SIZE
        return self.erased_page

    def read_sector(self, page, sector):
        if not 0 <= sector < 4:
            raise ValueError('NAND sector outside page')
        data = self.read_page(page)
        return data[sector*512:(sector+1)*512] + data[2048+sector*16:2048+(sector+1)*16]

    def read_oob_word(self, page, column):
        if not 0 <= column < 32:
            raise ValueError('NAND spare word outside page')
        data = self.read_page(page)
        return int.from_bytes(data[2048+column*2:2050+column*2], 'little')

    def erase_block(self, block):
        if not 0 <= block < self.BLOCKS:
            raise ValueError('NAND block outside device')
        for page in range(block*self.PAGES_PER_BLOCK, (block+1)*self.PAGES_PER_BLOCK):
            self.pages.pop(page, None)
        self.erased_blocks.add(block)

    def program_sector(self, page, sector, data):
        if not 0 <= sector < 4 or len(data) != 528:
            raise ValueError('NAND programming requires one 512+16-byte sector')
        current = bytearray(self.read_page(page))
        for start, payload in ((sector*512, data[:512]), (2048+sector*16, data[512:])):
            for i, value in enumerate(payload):
                current[start+i] &= value  # NAND programming can only clear bits.
        self.pages[page] = bytes(current)

    def state(self):
        return dict(self.metadata, stored_pages=sorted(self.pages), blocks=self.BLOCKS,
                    pages_per_block=self.PAGES_PER_BLOCK, page_size=self.PAGE_SIZE,
                    oob_size=self.OOB_SIZE, absent_pages_assumed_erased=not bool(self.regions),
                    unbacked_pages_assumed_erased=True, explicitly_erased_blocks=sorted(self.erased_blocks),
                    backing_regions=[dict(start=start, size=len(data)) for start, data in self.regions])


def load_pdl_payloads(image, firmware):
    """Use page-aligned container sections at their declared NAND byte addresses.

    CONFIG has address zero but is not a raw MIBIB block; it is deliberately excluded.
    No fabricated EFS, factory settings or spare/ECC data are supplied.
    """
    from .bootstrap import section_directory
    if firmware.sha256 != image.metadata.get('firmware_sha256'):
        raise ValueError('PDL backing must match the reconstructed MIBIB firmware')
    partitions = {p['name']: p for p in image.metadata['partitions']}
    names = dict(INFO='INFO', AMSS='AMSS', RSC='RSC', DICTIONARY='DIC', SYMBOL='SYM',
                 QCSBL='QCSBL', OEMSBL='OEMSBL1', OEMEXTBL='OEMEXT')
    regions, sources = [], []
    block_size = image.PAGES_PER_BLOCK*image.PAGE_SIZE
    for name, section in section_directory(firmware.data).items():
        if name not in names:
            continue
        partition = partitions['0:'+names[name]]
        if (section['flash_address'] != partition['start_block']*block_size
                or section['size'] > partition['length_blocks']*block_size):
            raise ValueError(f'PDL section {name} disagrees with converted partition table')
        start, size, offset = section['flash_address'], section['size'], section['offset']
        regions.append((start, memoryview(firmware.data)[offset:offset+size]))
        sources.append(dict(name=name, flash_address=start, size=size, file_offset=offset))
    metadata = dict(image.metadata, pdl_payloads=sources, pdl_payloads_loaded=True,
                    payload_oob_assumed_erased=True)
    return SparseNAND(image.pages, metadata, regions)


def crc32_mibib(data, seed=0):
    """crc_32_calc 0x212014: MSB first, poly 04C11DB7, no initial/final XOR."""
    crc = seed
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ (0x04C11DB7 if crc & 0x80000000 else 0)) & 0xFFFFFFFF
    return crc


def convert_pdl_partition_table(firmware):
    """Execute this exact firmware's unmodified user->system table converter.

    Getter stubs supply the geometry from its Hynix device record; all blocks
    are assumed good. The device-type getter is 1 in the same Hynix record.
    """
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                   UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR,
                                   UC_ARM_REG_CPSR, UC_ARM_REG_PC)
    if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
        raise ValueError('MIBIB reconstruction supports only IM-U590S S0189128')
    user = firmware.data[0x144:0x144+0x1D0]
    if struct.unpack_from('<4I', user) != (0xAA7D1B9A, 0x1F7D48BC, 3, 13):
        raise ValueError('Unexpected PDL user partition table')
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM_926)
    ranges = ((0x210000, 0x20000), (0x252C000, 0x3000),
              (0xF80000, 0x1000), (0x2B2D000, 0x1000))
    for base, size in (*ranges, (0x70000000, 0x20000)):
        uc.mem_map(base, size)
    for segment in firmware.segments:
        for base, size in ranges:
            lo, hi = max(segment.virtual, base), min(segment.virtual+segment.file_size, base+size)
            if lo < hi:
                uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                               segment.offset+hi-segment.virtual])
    device, source, output = 0x70000000, 0x70001000, 0x70002000
    for i, (offset, value) in enumerate(((0xC, 4096), (0x10, 64), (0x14, 2048),
                                        (0x1C, 1), (0x24, 0))):
        address = 0x70010000 + i*16
        uc.mem_write(address, struct.pack('<3I', 0xE59F0000, 0xE12FFF1E, value))
        uc.mem_write(device+offset, struct.pack('<I', address))
    uc.mem_write(source, user)
    for reg, value in ((UC_ARM_REG_R0, device), (UC_ARM_REG_R1, source),
                       (UC_ARM_REG_R2, output), (UC_ARM_REG_SP, 0x7000FFF0),
                       (UC_ARM_REG_LR, 0x70011001), (UC_ARM_REG_CPSR, 0xD3)):
        uc.reg_write(reg, value)
    uc.emu_start(0x21BD19, 0x70011000, count=1000000)
    if uc.reg_read(UC_ARM_REG_PC) != 0x70011000 or uc.reg_read(UC_ARM_REG_R0) != 1:
        raise ValueError('Firmware partition converter did not succeed')
    system = bytes(uc.mem_read(output, len(user)))
    if struct.unpack_from('<4I', system) != (0x55EE73AA, 0xE35EBDDB, 3, 13):
        raise ValueError('Unexpected converted system table')
    return user, system


def reconstruct_mibib(firmware):
    user, system = convert_pdl_partition_table(firmware)
    pages, copies = {}, []
    for block, age in ((0, 1), (1, 2)):
        data = [bytearray(b'\xff' * 2048) for _ in range(11)]
        data[0][:16] = struct.pack('<4I', 0xFE569FAC, 0xCD7F127A, 3, age)
        data[1][:len(system)] = system
        # The original reader checks the user-table magic/version on page 9.
        data[9][:len(user)] = user
        crc = 0
        for page in data[:10]:
            crc = crc32_mibib(page, crc)
        data[10][:16] = struct.pack('<4I', 0x9D41BEA1, 0xF1DED2EA, 1, crc)
        for index, page in enumerate(data):
            if page != b'\xff' * 2048:
                pages[block*64+index] = bytes(page) + b'\xff' * 64
        copies.append(dict(block=block, age=age, crc=crc))
    partitions = []
    for i in range(13):
        offset = 16+i*28
        name = system[offset:offset+16].split(b'\0')[0].decode('ascii')
        start, length, attributes = struct.unpack_from('<3I', system, offset+16)
        partitions.append(dict(name=name, start_block=start, length_blocks=length,
                               attributes=attributes))
    return SparseNAND(pages, dict(source='synthetic MIBIB from PDL; not a NAND dump',
                                  firmware_sha256=firmware.sha256, copies=copies,
                                  partitions=partitions, all_blocks_assumed_good=True,
                                  user_table_page=9, device_type=1))
