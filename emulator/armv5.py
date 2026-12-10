"""Small ARMv5 exception adapter; unsupported fault classes remain explicit.

Unicorn 2.1.4 reports an exception index but does not perform architectural
exception entry or populate ARM926 fault registers for the guest handler.
"""
import struct
from capstone.arm import ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM, ARM_INS_LDM, ARM_INS_STM, ARM_INS_POP, ARM_INS_PUSH
from capstone.arm import (ARM_INS_LDRT, ARM_INS_LDRBT, ARM_INS_LDRHT, ARM_INS_LDRSBT,
                          ARM_INS_LDRSHT, ARM_INS_STRT, ARM_INS_STRBT, ARM_INS_STRHT)
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_SP,
                               UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_SPSR)


def cp_read(uc, crn, opc2=0):
    return uc.cpr_read(15, 0, crn, 0, opc2, 0, False)


def cp_write(uc, crn, value, opc2=0):
    uc.cpr_write(15, 0, crn, 0, opc2, 0, False, value)


def effective_address(uc, insn):
    """Immediate/Thumb register-offset loads/stores and bounded stack lists."""
    # ARM single-register POP aliases a post-indexed LDR. Unicorn reports the
    # fault before writeback; retry must see the original SP.
    if insn.id in (ARM_INS_POP, ARM_INS_PUSH) and insn.operands and all(op.type == ARM_OP_REG for op in insn.operands):
        stack = uc.reg_read(UC_ARM_REG_SP)
        size = len(insn.operands)*4
        first = stack if insn.id == ARM_INS_POP else (stack-size) & 0xFFFFFFFF
        # Within one ARMv5 1-KiB permission subpage, the first transfer is the
        # faulting one. Crossing subpages could require partial-transfer state.
        if first >> 10 != (first+size-1) >> 10:
            raise ValueError('Stack transfer crosses a permission subpage')
        return first
    if insn.id in (ARM_INS_LDM, ARM_INS_STM) and len(insn.operands) > 1:
        if not all(op.type == ARM_OP_REG for op in insn.operands):
            raise ValueError('Unsupported multiple-transfer operands')
        name = insn.reg_name(insn.operands[0].reg)
        aliases = {'sb': 9, 'sl': 10, 'fp': 11, 'ip': 12}
        if name in aliases:
            base = uc.reg_read(UC_ARM_REG_R0+aliases[name])
        elif name == 'sp':
            base = uc.reg_read(UC_ARM_REG_SP)
        elif name.startswith('r') and name[1:].isdigit():
            base = uc.reg_read(UC_ARM_REG_R0+int(name[1:]))
        else:
            raise ValueError('Unsupported multiple-transfer base')
        size = (len(insn.operands)-1)*4
        if base >> 10 != (base+size-1) >> 10:
            # ARM926 (base-restored abort model) reports the first word that aborts.
            # Only an increment-after transfer whose later word has no translation is
            # decided here; permission faults across subpages stay unsupported.
            if insn.mnemonic.split('.')[0] not in ('ldm', 'stm', 'ldmia', 'stmia'):
                raise ValueError('Multiple transfer crosses a permission subpage')
            for offset in range(0, size, 4):
                word = (base + offset) & 0xFFFFFFFF
                if _untranslated(uc, word):
                    return word
            raise ValueError('Multiple transfer crosses a permission subpage')
        return base
    if not insn.mnemonic.startswith(('ldr', 'str')):
        raise ValueError('Fault address decoding supports single loads/stores only')
    if insn.writeback and not (insn.post_index and len(insn.operands) == 3
                              and insn.operands[-1].type == ARM_OP_IMM):
        raise ValueError('Only immediate post-indexed writeback is supported')
    memory = [op for op in insn.operands if op.type == ARM_OP_MEM]
    if len(memory) != 1:
        raise ValueError('Unsupported fault address operand')
    operand = memory[0]
    mem = operand.mem
    index = 0
    if mem.index:
        # ARMv5 Thumb format 7/8: unsigned, unshifted low-register offset.
        # ARM shifted/subtracted offsets and writeback remain unsupported.
        name = insn.reg_name(mem.index)
        if (not uc.reg_read(UC_ARM_REG_CPSR) & 32 or insn.size != 2
                or insn.writeback or operand.shift.type or operand.subtracted
                or mem.scale != 1 or mem.lshift or mem.disp
                or name not in tuple(f'r{i}' for i in range(8))):
            raise ValueError('Unsupported register-offset fault address')
        index = uc.reg_read(UC_ARM_REG_R0+int(name[1:]))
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
    return (base + mem.disp + index) & 0xFFFFFFFF


def _untranslated(uc, address):
    """True when the MMU walk for address ends in a fault (invalid) descriptor."""
    if not cp_read(uc, 1) & 1:
        return False
    l1 = (cp_read(uc, 2) & 0xFFFFC000) + (address >> 20)*4
    desc = struct.unpack('<I', uc.mem_read(l1, 4))[0]
    if desc & 3 == 0:
        return True
    if desc & 3 == 1:
        l2 = (desc & 0xFFFFFC00) + ((address >> 12) & 255)*4
        return struct.unpack('<I', uc.mem_read(l2, 4))[0] & 3 == 0
    return False


def classify_fault(uc, address, access=None, force_user=False):
    """Prove translation/domain or AP=1..3 section/small-page permission faults."""
    if not cp_read(uc, 1) & 1:
        raise ValueError('Cannot classify an abort with MMU disabled')
    l1 = (cp_read(uc, 2) & 0xFFFFC000) + (address >> 20)*4
    desc = struct.unpack('<I', uc.mem_read(l1, 4))[0]
    if desc & 3 == 0:
        return dict(status=5, descriptor_address=l1, descriptor=desc)
    domain = (desc >> 5) & 15
    domain_access = (cp_read(uc, 3) >> (domain*2)) & 3
    if domain_access in (0, 2):
        code = 9 if desc & 3 == 2 else 11
        return dict(status=code | (domain << 4), descriptor_address=l1,
                    descriptor=desc, domain=domain, domain_access=domain_access)
    if desc & 3 == 1:
        l2 = (desc & 0xFFFFFC00) + ((address >> 12) & 255)*4
        leaf = struct.unpack('<I', uc.mem_read(l2, 4))[0]
        if leaf & 3 == 0:
            return dict(status=7 | ((desc >> 1) & 0xF0), descriptor_address=l2, descriptor=leaf)
        if leaf & 3 != 2:
            raise ValueError('Permission classification requires a small page or section')
        ap = (leaf >> (4+2*((address >> 10) & 3))) & 3
        descriptor_address, descriptor, code = l2, leaf, 15
    elif desc & 3 == 2:
        ap = (desc >> 10) & 3
        descriptor_address, descriptor, code = l1, desc, 13
    else:
        raise ValueError('Unsupported first-level descriptor')
    # Manager domains bypass AP; AP=0 depends on SCTLR S/R and is deliberately
    # left unsupported. Never manufacture a permission abort for an allowed access.
    if domain_access != 1 or access not in ('read', 'write') or ap == 0:
        raise ValueError('Abort is not a supported translation/domain/permission fault')
    user = force_user or uc.reg_read(UC_ARM_REG_CPSR) & 31 == 0x10
    denied = user and (ap == 1 or ap == 2 and access == 'write')
    if not denied:
        raise ValueError('Page permissions allow the reported access')
    return dict(status=code | (domain << 4), descriptor_address=descriptor_address,
                descriptor=descriptor, domain=domain, domain_access=domain_access,
                access=access, user_access=user, ap=ap, permission_fault=True)


def fault_access(instruction):
    """Direction and privilege override of supported faulting memory operations."""
    if instruction.id in (ARM_INS_STM, ARM_INS_PUSH) or instruction.mnemonic.startswith('str'):
        access = 'write'
    elif instruction.id in (ARM_INS_LDM, ARM_INS_POP) or instruction.mnemonic.startswith('ldr'):
        access = 'read'
    else:
        raise ValueError('Unsupported permission-fault access type')
    force_user = instruction.id in (ARM_INS_LDRT, ARM_INS_LDRBT, ARM_INS_LDRHT,
                                   ARM_INS_LDRSBT, ARM_INS_LDRSHT, ARM_INS_STRT,
                                   ARM_INS_STRBT, ARM_INS_STRHT)
    return access, force_user


def enter_exception(uc, number, instruction=None):
    """Route UDF / SVC / proven MMU aborts to original guest vectors."""
    pc = uc.reg_read(UC_ARM_REG_PC)
    old = uc.reg_read(UC_ARM_REG_CPSR)
    control = cp_read(uc, 1)
    event = dict(number=number, pc=pc, old_cpsr=old)
    if number == 2:
        mode, vector, return_address = 0x13, 8, pc
    elif number == 1:
        # Undefined instruction: PC is the undefined instruction; LR = next instruction.
        mode, vector = 0x1B, 4
        return_address = pc + (2 if old & 0x20 else 4)
    elif number in (3, 4):
        if number == 4 and instruction is None:
            raise ValueError('Data abort requires the decoded faulting instruction')
        address = pc if number == 3 else effective_address(uc, instruction)
        access, force_user = ('read', False) if number == 3 else fault_access(instruction)
        fault = classify_fault(uc, address, access, force_user)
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


def enter_irq(uc):
    """Take an external IRQ before PC, or return None if masked.

    The caller retains pending requests; this adapter has no interrupt queue.

    This is an instruction boundary, so LR_irq = next instruction address + 4,
    including Thumb state. SUBS pc,lr,#4 restores the interrupted instruction.
    No interrupt source, controller status or timer event is synthesized here.
    """
    old = uc.reg_read(UC_ARM_REG_CPSR)
    if old & 0x80:
        return None
    pc = uc.reg_read(UC_ARM_REG_PC)
    vector = (0xFFFF0000 if cp_read(uc, 1) & (1 << 13) else 0) + 0x18
    uc.reg_write(UC_ARM_REG_CPSR, (old & ~0x3F) | 0x12 | 0x80)
    uc.reg_write(UC_ARM_REG_SPSR, old)
    uc.reg_write(UC_ARM_REG_LR, (pc + 4) & 0xFFFFFFFF)
    uc.reg_write(UC_ARM_REG_PC, vector)
    return dict(kind='irq', pc=pc, old_cpsr=old, vector=vector,
                return_address=(pc + 4) & 0xFFFFFFFF)


def is_permanently_undefined(raw, thumb):
    """ARM UDF (cond 1110, 0111 1111 xxxx ... 1111 xxxx) or Thumb UDF (0xDExx)."""
    if thumb:
        return len(raw) >= 2 and raw[1] == 0xDE
    if len(raw) < 4:
        return False
    word = int.from_bytes(raw[:4], 'little')
    return (word & 0xFFF000F0) == 0xE7F000F0
