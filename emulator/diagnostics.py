"""Bounded read-only call snapshots for the verified firmware probe."""
from unicorn import UcError
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_CPSR
import struct


MEMFILL_ENTRY = 0x018D34B0  # Shared ARM fill body, before PUSH LR; __rt_memclr_w sets R2=0 at +0x34AC.
QDSP_READY_POLL = 0x012340DC
USB_TRACE_SITES = {
    0x0212ACC6: 'USB HAL chip dispatch',
    0x0212AF14: 'USB HAL base setup',
    0x0212AF36: 'USB HAL base store',
    0x01B086FE: 'HAL_hsusb_Write32',
}


def usb_context_snapshot(engine, address, instruction_count, read_guest):
    sample = dict(pc=address, site=USB_TRACE_SITES[address], instruction_count=instruction_count,
                  registers={f'r{i}': engine.reg_read(UC_ARM_REG_R0+i) for i in range(4)},
                  caller_lr=engine.reg_read(UC_ARM_REG_LR))
    try:
        context = int.from_bytes(read_guest(0x030CDC38, 4), 'little')
        sample['context'] = context
        sample['count'] = read_guest(0x030CDC3C, 1)[0]
        sample['entries'] = [list(struct.unpack('<5I', read_guest(context+i*20, 20)))
                             for i in range(min(sample['count'], 3))]
        sample['base_candidates'] = list(struct.unpack('<3I', read_guest(0x030F1FFC, 12)))
    except (UcError, ValueError) as error:
        sample['error'] = str(error)
    return sample


def qdsp_ready_snapshot(engine, instruction_count, read_guest, translate):
    pointer = engine.reg_read(UC_ARM_REG_R0)
    sample = dict(instruction_count=instruction_count, pointer=pointer,
                  elapsed=engine.reg_read(UC_ARM_REG_R0+4))
    try:
        sample['physical'] = translate(pointer)
        sample['value'] = int.from_bytes(read_guest(pointer, 2), 'little')
        context = int.from_bytes(read_guest(0x05F17C1C, 4), 'little')
        sample['register_table'] = context+0x380
        sample['register_pointers'] = list(struct.unpack('<16I', read_guest(context+0x380, 64)))
        sample['image'] = int.from_bytes(read_guest(0x0321CCF4, 4), 'little')
    except (UcError, ValueError) as error:
        sample['error'] = str(error)
    return sample


def memory_fill_snapshot(engine, instruction_count, read_guest):
    snapshot = dict(instruction_count=instruction_count,
        destination=engine.reg_read(UC_ARM_REG_R0), length=engine.reg_read(UC_ARM_REG_R0+1),
        fill_word=engine.reg_read(UC_ARM_REG_R0+2), caller_lr=engine.reg_read(UC_ARM_REG_LR), sp=engine.reg_read(UC_ARM_REG_SP),
        cpsr=engine.reg_read(UC_ARM_REG_CPSR),
        registers={f'r{i}': engine.reg_read(UC_ARM_REG_R0+i) for i in range(4, 8)})
    try:
        snapshot['stack_bytes'] = read_guest(snapshot['sp'], 64).hex()
    except (UcError, ValueError) as error:
        snapshot['stack_error'] = str(error)
    return snapshot
