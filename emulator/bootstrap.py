"""Reconstruct S0189128 shared configuration using original QCSBL/AMSS code.

This is a bounded pre-ELF preparation, not emulation of the entire boot chain.
"""
import hashlib
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP,
                               UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)

S0189128_SHA = '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2'


def section_directory(data):
    """Observed PDL v1 trailer: 16-byte header, 96-byte records, 16-byte footer."""
    if len(data) < 32:
        raise ValueError('Short PDL trailer')
    start = struct.unpack_from('<I', data, len(data)-4)[0]
    if start > len(data)-32 or data[start:start+16] != struct.pack('<4I', 1, 0, 0, 0):
        raise ValueError('Invalid PDL directory header')
    if data[-16:-4] != bytes(12) or (len(data)-start-32) % 96:
        raise ValueError('Invalid PDL directory size/footer')
    sections = {}
    for offset in range(start+16, len(data)-16, 96):
        fields = struct.unpack_from('<12I', data, offset)
        name = data[offset+48:offset+68].split(b'\0')[0].decode('ascii')
        source, size = fields[2], fields[4]
        if not name or name in sections or source+size > start:
            raise ValueError('Invalid PDL section range/name')
        sections[name] = dict(directory_offset=offset, offset=source, size=size,
                              flash_address=fields[3], type=fields[0])
    return sections


def configuration_table(firmware):
    if firmware.sha256 != S0189128_SHA:
        raise ValueError('Bootstrap code addresses require the verified S0189128 PDL')
    directory = section_directory(firmware.data)
    config, qcsbl = directory['CONFIG'], directory['QCSBL']
    raw = firmware.data[config['offset']:config['offset']+0x550]
    load, code_size = struct.unpack_from('<II', raw, 0x10)
    if load != 0x40000 or code_size != 0xB084:
        raise ValueError('Unexpected CONFIG/QCSBL load description')
    code = firmware.data[qcsbl['offset']+0x800:qcsbl['offset']+0x800+code_size]
    engine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    engine.ctl_set_cpu_model(UC_CPU_ARM_926)
    engine.mem_map(0x40000, 0x20000)
    engine.mem_write(load, code)
    engine.mem_map(0x100000, 0x1000)
    engine.mem_write(0x100000, raw)
    engine.mem_map(0x200000, 0x2000)
    engine.mem_write(0x200000, struct.pack('<I', 0x100000))
    # Original parser's output pointer, established by QCSBL init at 0x40758.
    engine.mem_write(0x4B084, struct.pack('<I', 0x4B104))
    engine.reg_write(UC_ARM_REG_R0, 0x200000)
    engine.reg_write(UC_ARM_REG_SP, 0x201000)
    engine.reg_write(UC_ARM_REG_LR, 0x50000)
    engine.reg_write(UC_ARM_REG_CPSR, 0xD3)
    count = [0]
    def instruction(*_):
        count[0] += 1
    engine.hook_add(UC_HOOK_CODE, instruction)
    engine.emu_start(0x40460, 0x50000, count=50000)
    if engine.reg_read(UC_ARM_REG_PC) != 0x50000:
        raise ValueError('Original QCSBL config parser did not return within budget')
    table = bytes(engine.mem_read(0x4B104, 0x630))
    if struct.unpack_from('<I', table)[0] != 1:
        raise ValueError('QCSBL did not mark the configuration initialized')
    return table, dict(directory=directory, qcsbl_load=load, parser_entry=0x40460,
                       parser_instructions=count[0], table_size=len(table),
                       table_sha256=hashlib.sha256(table).hexdigest(),
                       config_source_sha256=hashlib.sha256(raw).hexdigest(),
                       qcsbl_code_sha256=hashlib.sha256(code).hexdigest(),
                       assumption='CONFIG records presented to original parser from the partition start; hardware loader not executed')


def progressive_boot_table(firmware):
    """Execute QCSBL's direct-memory ELF path; no emulated NAND reads/hashes."""
    if firmware.sha256 != S0189128_SHA:
        raise ValueError('Progressive bootstrap requires verified S0189128')
    qcsbl = section_directory(firmware.data)['QCSBL']
    code = firmware.data[qcsbl['offset']+0x800:qcsbl['offset']+0x800+0xB084]
    engine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    engine.ctl_set_cpu_model(UC_CPU_ARM_926)
    engine.mem_map(0x40000, 0x20000)
    engine.mem_write(0x40000, code)
    engine.mem_map(0x100000, 0x2000)
    engine.mem_write(0x100000, firmware.data[firmware.base:firmware.base+0x2000])
    engine.mem_map(0x200000, 0x2000)
    # QCSBL loader state: output block pointer and directly accessible ELF base.
    engine.mem_write(0x4AF98, struct.pack('<I', 0x4BF48))
    engine.mem_write(0x4B088+0x58, struct.pack('<I', 0x100000))
    engine.reg_write(UC_ARM_REG_R0, 0x100000)
    engine.reg_write(UC_ARM_REG_R1, 1)
    engine.reg_write(UC_ARM_REG_SP, 0x201000)
    engine.reg_write(UC_ARM_REG_LR, 0x50000)
    engine.reg_write(UC_ARM_REG_CPSR, 0xD3)
    count = [0]
    def instruction(*_):
        count[0] += 1
    engine.hook_add(UC_HOOK_CODE, instruction)
    engine.emu_start(0x41D00, 0x50000, count=50000)
    if engine.reg_read(UC_ARM_REG_PC) != 0x50000 or engine.reg_read(UC_ARM_REG_R0) != 1:
        raise ValueError('Original QCSBL progressive block builder did not succeed')
    table = bytes(engine.mem_read(0x4BF48, 0x8994))
    expected_header = (0xEFBEADDE, 0x98765432, 5, len(firmware.segments), firmware.entry_virtual)
    if struct.unpack_from('<5I', table) != expected_header:
        raise ValueError('Progressive header does not match the input ELF')
    elf = struct.unpack_from('<16sHHIIIIIHHHHHH', firmware.data, firmware.base)
    if elf[10] != len(firmware.segments) or elf[5]+elf[9]*elf[10] > 0x2000:
        raise ValueError('Unsupported ELF program header arrangement')
    for i in range(elf[10]):
        kind, off, va, pa, fs, ms, flags, alignment = struct.unpack_from(
            '<8I', firmware.data, firmware.base+elf[5]+elf[9]*i)
        if struct.unpack_from('<8I', table, 20+32*i) != (flags, off, va, pa, fs, ms, flags, alignment):
            raise ValueError(f'Progressive segment {i} does not match ELF')
    return table, dict(builder_entry=0x41D00, builder_instructions=count[0],
                       table_size=len(table), table_sha256=hashlib.sha256(table).hexdigest(),
                       segment_count=elf[10], entry=firmware.entry_virtual,
                       assumption='Original QCSBL direct-memory ELF path; NAND reads and post-load hash population not reproduced')


def reset_boot_table(firmware):
    """Original OEMSBL ID 14 creator under an explicit cold-reset hypothesis."""
    if firmware.sha256 != S0189128_SHA:
        raise ValueError('Reset bootstrap requires verified S0189128')
    section = section_directory(firmware.data)['OEMSBL']
    raw = firmware.data[section['offset']:section['offset']+section['size']]
    # Each PDL flash block has an 0x800-byte prefix outside the linked code.
    code = b''.join(raw[i+0x800:i+0x20000] for i in range(0, len(raw), 0x20000))
    engine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    engine.ctl_set_cpu_model(UC_CPU_ARM_926)
    for address, size in ((0x60000, 0x80000), (0x0AA00000, 0x1000),
                          (0x0ACDE000, 0x1000), (0x100000, 0x10000), (0x200000, 0x2000)):
        engine.mem_map(address, size)
    engine.mem_write(0x60000, code)
    reads = []
    def reset_read(uc, offset, size, user):
        if offset != 0x418 or size != 4:
            raise ValueError('Unexpected OEMSBL reset register read')
        reads.append(dict(address=0x80005000+offset, size=size, value=0))
        return 0
    def reject_write(*_):
        raise ValueError('Unexpected OEMSBL reset register write')
    engine.mmio_map(0x80005000, 0x1000, reset_read, None, reject_write, None)
    count = [0]
    def instruction(*_):
        count[0] += 1
    engine.hook_add(UC_HOOK_CODE, instruction)
    for address, args in ((0x6AD70, (0x100000, 0x10000)), (0x941C8, ())):
        engine.reg_write(UC_ARM_REG_CPSR, 0xD3)
        for i in range(4):
            engine.reg_write(UC_ARM_REG_R0+i, args[i] if i < len(args) else 0)
        engine.reg_write(UC_ARM_REG_SP, 0x201000)
        engine.reg_write(UC_ARM_REG_LR, 0x202000)
        engine.emu_start(address, 0x202000, count=10000)
        if engine.reg_read(UC_ARM_REG_PC) != 0x202000:
            raise ValueError('Original OEMSBL reset creator did not return')
    payload = struct.unpack('<I', engine.mem_read(0x0ACDEB38, 4))[0]
    if not 0x100010 <= payload <= 0x10FFF4:
        raise ValueError('Reset payload outside isolated shared region')
    header = struct.unpack('<4I', engine.mem_read(payload-16, 16))
    if header != (0xA1B2C3E2, 0x1C, 0xABCDEF00, 0x1C) or len(reads) != 1:
        raise ValueError('Unexpected OEMSBL reset segment/header')
    table = bytes(engine.mem_read(payload, 12))
    return table, dict(creator_entry=0x941C8, preparation_instructions=count[0],
                       table_size=len(table), table_sha256=hashlib.sha256(table).hexdigest(),
                       reset_register_reads=reads,
                       assumption='Cold reset: zero isolated RAM, boot-reason global and reset-status register; warm reset not reproduced')


def prepare_shared_configuration(engine, firmware, progressive=False, reset=False):
    table, metadata = configuration_table(firmware)
    scratch, shared, shared_size = 0x7FFF0000, 0x032DC000, 0xB000
    context = engine.context_save()
    engine.mem_map(scratch, 0x10000)
    sentinel = scratch+0xFF00
    output = scratch+0x100
    def call(address, args):
        engine.reg_write(UC_ARM_REG_CPSR, 0xD3)
        for i in range(4):
            engine.reg_write(UC_ARM_REG_R0+i, args[i] if i < len(args) else 0)
        engine.reg_write(UC_ARM_REG_SP, scratch+0xE000)
        engine.reg_write(UC_ARM_REG_LR, sentinel | 1)
        engine.emu_start(address | 1, sentinel, count=50000)
        if engine.reg_read(UC_ARM_REG_PC) != sentinel:
            raise ValueError(f'AMSS bootstrap helper {address:#x} did not return')
        return engine.reg_read(UC_ARM_REG_R0)
    try:
        call(0x021454DA, [shared, shared_size])  # boot_shared_seg_oemsbl_init
        call(0x02145604, [8, 0x644, 0, output])  # boot_shared_seg_alloc
        segment = struct.unpack('<I', engine.mem_read(output, 4))[0]
        if not shared <= segment <= shared+shared_size-0x644:
            raise ValueError('Shared config allocation outside its reserved region')
        # Reproduce the observed OEMSBL copy (PDL offset 0x0E76B2E0).
        engine.mem_write(segment+0x10, struct.pack('<I', 0x103B5D7F))
        engine.mem_write(segment+0x14, table)
        status = call(0x021455B4, [8, output])  # original consumer lookup
        found = struct.unpack('<I', engine.mem_read(output, 4))[0]
        if status != 0 or found != segment:
            raise ValueError('Original AMSS lookup rejected reconstructed config')
        metadata.update(shared_base=shared, shared_size=shared_size, segment=segment,
                        payload_address=segment+0x14, lookup_status=status,
                        segment_header=bytes(engine.mem_read(segment, 0x14)).hex(),
                        preparation='Original AMSS init/alloc/get_data; observed magic+payload copy; CPU context restored')
        if progressive:
            pboot, details = progressive_boot_table(firmware)
            call(0x02145604, [9, len(pboot)+0x10, 0, output])
            psegment = struct.unpack('<I', engine.mem_read(output, 4))[0]
            if not shared <= psegment <= shared+shared_size-len(pboot)-0x10:
                raise ValueError('Progressive segment allocation outside shared memory')
            engine.mem_write(psegment+0x10, pboot)
            status = call(0x021455B4, [9, output])
            if status != 0 or struct.unpack('<I', engine.mem_read(output, 4))[0] != psegment:
                raise ValueError('Original AMSS lookup rejected progressive block')
            details.update(segment=psegment, payload_address=psegment+0x10, lookup_status=status)
            metadata['progressive_boot'] = details
        if reset:
            reset_data, details = reset_boot_table(firmware)
            call(0x02145604, [14, len(reset_data)+0x10, 0, output])
            rsegment = struct.unpack('<I', engine.mem_read(output, 4))[0]
            if not shared <= rsegment <= shared+shared_size-len(reset_data)-0x10:
                raise ValueError('Reset segment allocation outside shared memory')
            engine.mem_write(rsegment+0x10, reset_data)
            status = call(0x021455B4, [14, output])
            if status != 0 or struct.unpack('<I', engine.mem_read(output, 4))[0] != rsegment:
                raise ValueError('Original AMSS lookup rejected reset segment')
            details.update(segment=rsegment, payload_address=rsegment+0x10, lookup_status=status)
            metadata['reset_boot'] = details
    finally:
        engine.context_restore(context)
        engine.mem_unmap(scratch, 0x10000)
    return metadata
