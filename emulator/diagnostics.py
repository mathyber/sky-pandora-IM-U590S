"""Bounded read-only call snapshots for the verified firmware probe."""
from unicorn import UcError
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_CPSR


MEMFILL_ENTRY = 0x018D34B0  # Shared ARM fill body, before PUSH LR; __rt_memclr_w sets R2=0 at +0x34AC.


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
