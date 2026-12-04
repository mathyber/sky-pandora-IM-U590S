"""Small ARMv5 exception adapter; unsupported fault classes remain explicit.

Unicorn 2.1.4 reports an exception index but does not perform architectural
exception entry or populate ARM926 fault registers for the guest handler.
"""
import struct
from capstone.arm import ARM_OP_MEM
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_SP,
                               UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_SPSR)


def cp_read(uc, crn, opc2=0):
    return uc.cpr_read(15, 0, crn, 0, opc2, 0, False)


def cp_write(uc, crn, value, opc2=0):
    uc.cpr_write(15, 0, crn, 0, opc2, 0, False, value)


def effective_address(uc, insn):
    """Single immediate-offset load/store only; reject other forms explicitly."""
    if not insn.mnemonic.startswith(('ldr', 'str')) or insn.writeback:
        raise ValueError('Fault address decoding supports single non-writeback loads/stores only')
    memory = [op.mem for op in insn.operands if op.type == ARM_OP_MEM]
    if len(memory) != 1 or memory[0].index:
        raise ValueError('Unsupported fault address operand')
    mem = memory[0]
    name = insn.reg_name(mem.base)
    special = {'sp': UC_ARM_REG_SP, 'lr': UC_ARM_REG_LR, 'pc': UC_ARM_REG_PC,
               'sb': UC_ARM_REG_R0+9, 'sl': UC_ARM_REG_R0+10,
               'fp': UC_ARM_REG_R0+11, 'ip': UC_ARM_REG_R0+12}
    if name.startswith('r') and name[1:].isdigit():
        reg = UC_ARM_REG_R0 + int(name[1:])
    elif name in special:
        reg = special[name]
    else:
        raise ValueError(f'Unsupported address register {name}')
    base = uc.reg_read(reg)
    if reg == UC_ARM_REG_PC:
        base = (insn.address + (4 if uc.reg_read(UC_ARM_REG_CPSR) & 32 else 8)) & ~3
    return (base + mem.disp) & 0xFFFFFFFF


def translation_fault(uc, address):
    """Return ARMv5 translation FSR only when the page tables prove that fault."""
    if not cp_read(uc, 1) & 1:
        raise ValueError('Cannot classify an abort with MMU disabled')
    l1 = (cp_read(uc, 2) & 0xFFFFC000) + (address >> 20)*4
    desc = struct.unpack('<I', uc.mem_read(l1, 4))[0]
    if desc & 3 == 0:
        return dict(status=5, descriptor_address=l1, descriptor=desc)
    if desc & 3 == 1:
        l2 = (desc & 0xFFFFFC00) + ((address >> 12) & 255)*4
        leaf = struct.unpack('<I', uc.mem_read(l2, 4))[0]
        if leaf & 3 == 0:
            return dict(status=7 | ((desc >> 1) & 0xF0), descriptor_address=l2, descriptor=leaf)
    raise ValueError('Abort is not a supported page-table translation fault')


def enter_exception(uc, number, instruction=None):
    """Route SVC / proven translation aborts to original guest vectors."""
    pc = uc.reg_read(UC_ARM_REG_PC)
    old = uc.reg_read(UC_ARM_REG_CPSR)
    control = cp_read(uc, 1)
    event = dict(number=number, pc=pc, old_cpsr=old)
    if number == 2:
        mode, vector, return_address = 0x13, 8, pc
    elif number in (3, 4):
        if number == 4 and instruction is None:
            raise ValueError('Data abort requires the decoded faulting instruction')
        address = pc if number == 3 else effective_address(uc, instruction)
        fault = translation_fault(uc, address)
        event.update(fault, fault_address=address)
        if number == 4:
            cp_write(uc, 5, fault['status'])
            cp_write(uc, 6, address)
        else:
            cp_write(uc, 5, fault['status'], opc2=1)
        mode, vector = 0x17, (0x10 if number == 4 else 0x0C)
        return_address = pc + (8 if number == 4 else 4)
    else:
        raise ValueError(f'Unsupported exception index {number}')
    vector += 0xFFFF0000 if control & (1 << 13) else 0
    # Mode change selects banked LR/SPSR; preserve condition flags and FIQ mask.
    uc.reg_write(UC_ARM_REG_CPSR, (old & ~0x3F) | mode | 0x80)
    uc.reg_write(UC_ARM_REG_SPSR, old)
    uc.reg_write(UC_ARM_REG_LR, return_address & 0xFFFFFFFF)
    uc.reg_write(UC_ARM_REG_PC, vector)
    event.update(vector=vector, return_address=return_address & 0xFFFFFFFF)
    return event
