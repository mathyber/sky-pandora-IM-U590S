"""Reconstruct S0189128 shared configuration using original QCSBL/AMSS code.

This is a bounded pre-ELF preparation, not emulation of the entire boot chain.
"""
import hashlib
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_SP,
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


def prepare_shared_configuration(engine, firmware):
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
    finally:
        engine.context_restore(context)
        engine.mem_unmap(scratch, 0x10000)
    return metadata
