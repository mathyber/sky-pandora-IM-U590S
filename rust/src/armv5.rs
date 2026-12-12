//! ARMv5 exception adapter (emulator/armv5.py): Unicorn 2.1.4 reports an exception index but
//! does not perform exception entry or fill the ARM926 fault registers.
//!
//! Python decodes the faulting instruction with Capstone; this port decodes the same supported
//! subset itself (single loads/stores with immediate offset, Thumb register offset, stack lists,
//! increment-after multiple transfers) and refuses everything else, like the Python adapter.
use crate::uc::{self, Engine};

pub type E<T> = Result<T, String>;

fn cp1(e: &Engine) -> u32 {
    e.cp15(1, 0, 0, 0)
}

/// Physical translation through the guest page tables (run.py instruction_physical).
pub fn translate(e: &Engine, address: u32) -> E<u32> {
    if cp1(e) & 1 == 0 {
        return Ok(address);
    }
    let table = e.cp15(2, 0, 0, 0) & 0xFFFF_C000;
    let desc = e.read_u32((table + (address >> 20) * 4) as u64).map_err(|x| x.to_string())?;
    if desc & 3 == 2 {
        return Ok((desc & 0xFFF0_0000) | (address & 0xFFFFF));
    }
    if desc & 3 == 1 {
        let small = e.read_u32(((desc & 0xFFFF_FC00) + ((address >> 12) & 255) * 4) as u64).map_err(|x| x.to_string())?;
        if small & 3 == 1 {
            return Ok((small & 0xFFFF_0000) | (address & 0xFFFF));
        }
        if small & 3 == 2 {
            return Ok((small & 0xFFFF_F000) | (address & 4095));
        }
    }
    Err(format!("Unsupported observer translation for {address:#x}: {desc:#x}"))
}

/// Decoded memory operation of a faulting instruction.
#[derive(Debug, Clone, Copy)]
pub struct MemOp {
    pub address: u32,
    pub write: bool,
    pub force_user: bool,
}

fn untranslated(e: &Engine, address: u32) -> bool {
    if cp1(e) & 1 == 0 {
        return false;
    }
    let l1 = (e.cp15(2, 0, 0, 0) & 0xFFFF_C000) + (address >> 20) * 4;
    let Ok(desc) = e.read_u32(l1 as u64) else { return false };
    if desc & 3 == 0 {
        return true;
    }
    if desc & 3 == 1 {
        let l2 = (desc & 0xFFFF_FC00) + ((address >> 12) & 255) * 4;
        return e.read_u32(l2 as u64).map(|d| d & 3 == 0).unwrap_or(false);
    }
    false
}

fn reg(e: &Engine, r: u32) -> u32 {
    match r {
        13 => e.reg(uc::REG_SP),
        14 => e.reg(uc::REG_LR),
        15 => e.reg(uc::REG_PC),
        n => e.reg(uc::REG_R0 + n as i32),
    }
}

fn stack_list(e: &Engine, count: u32, pop: bool, write: bool) -> E<MemOp> {
    let stack = e.reg(uc::REG_SP);
    let size = count * 4;
    let first = if pop { stack } else { stack.wrapping_sub(size) };
    if first >> 10 != first.wrapping_add(size - 1) >> 10 {
        return Err("Stack transfer crosses a permission subpage".into());
    }
    Ok(MemOp { address: first, write, force_user: false })
}

fn multiple(e: &Engine, base_reg: u32, count: u32, write: bool) -> E<MemOp> {
    let base = reg(e, base_reg);
    let size = count * 4;
    if base >> 10 != base.wrapping_add(size - 1) >> 10 {
        let mut offset = 0;
        while offset < size {
            let word = base.wrapping_add(offset);
            if untranslated(e, word) {
                return Ok(MemOp { address: word, write, force_user: false });
            }
            offset += 4;
        }
        return Err("Multiple transfer crosses a permission subpage".into());
    }
    Ok(MemOp { address: base, write, force_user: false })
}

/// Fault address and access of the instruction at `pc` (armv5.py effective_address / fault_access).
pub fn decode_fault(e: &Engine, pc: u32, thumb: bool) -> E<MemOp> {
    let physical = translate(e, pc)?;
    if thumb {
        let mut b = [0u8; 2];
        e.mem_read(physical as u64, &mut b).map_err(|x| x.to_string())?;
        decode_thumb(e, pc, u16::from_le_bytes(b) as u32)
    } else {
        let w = e.read_u32(physical as u64).map_err(|x| x.to_string())?;
        decode_arm(e, pc, w)
    }
}

fn decode_thumb(e: &Engine, pc: u32, h: u32) -> E<MemOp> {
    let rd_base = |rn: u32| reg(e, rn);
    match h >> 12 {
        0x6 | 0x7 => {
            // LDR/STR(B) Rd, [Rn, #imm5]
            let byte = h & 0x1000 != 0;
            let imm = (h >> 6) & 31;
            let address = rd_base((h >> 3) & 7).wrapping_add(if byte { imm } else { imm * 4 });
            Ok(MemOp { address, write: h & 0x800 == 0, force_user: false })
        }
        0x8 => {
            let address = rd_base((h >> 3) & 7).wrapping_add(((h >> 6) & 31) * 2);
            Ok(MemOp { address, write: h & 0x800 == 0, force_user: false })
        }
        0x9 => {
            let address = e.reg(uc::REG_SP).wrapping_add((h & 0xFF) * 4);
            Ok(MemOp { address, write: h & 0x800 == 0, force_user: false })
        }
        0x4 if h & 0xF800 == 0x4800 => {
            let address = ((pc + 4) & !3).wrapping_add((h & 0xFF) * 4);
            Ok(MemOp { address, write: false, force_user: false })
        }
        0x5 => {
            // register offset: STR/STRH/STRB/LDRSB/LDR/LDRH/LDRB/LDRSH Rd, [Rn, Rm]
            let opc = (h >> 9) & 7;
            let address = rd_base((h >> 3) & 7).wrapping_add(reg(e, (h >> 6) & 7));
            Ok(MemOp { address, write: opc <= 2, force_user: false })
        }
        0xB if h & 0x0600 == 0x0400 => {
            let pop = h & 0x800 != 0;
            let count = (h & 0xFF).count_ones() + ((h >> 8) & 1);
            stack_list(e, count, pop, !pop)
        }
        0xC => {
            let count = (h & 0xFF).count_ones();
            if count == 0 {
                return Err("Unsupported multiple-transfer operands".into());
            }
            multiple(e, (h >> 8) & 7, count, h & 0x800 == 0)
        }
        _ => Err(format!("Fault address decoding supports single loads/stores only (thumb {h:#06x})")),
    }
}

fn decode_arm(e: &Engine, pc: u32, w: u32) -> E<MemOp> {
    let rn = (w >> 16) & 15;
    let p = w & (1 << 24) != 0;
    let u = w & (1 << 23) != 0;
    let wb = w & (1 << 21) != 0;
    let load = w & (1 << 20) != 0;
    let base = |e: &Engine| if rn == 15 { (pc + 8) & !3 } else { reg(e, rn) };
    if (w >> 26) & 3 == 1 {
        // LDR/STR(B)(T)
        if w & (1 << 25) != 0 {
            return Err("Unsupported register-offset fault address".into());
        }
        let imm = w & 0xFFF;
        // Capstone aliases: str rX, [sp, #-4]! = push {rX}; ldr rX, [sp], #4 = pop {rX}.
        if rn == 13 && imm == 4 && !load && p && !u && wb {
            return stack_list(e, 1, false, true);
        }
        if rn == 13 && imm == 4 && load && !p && u && !wb {
            return stack_list(e, 1, true, false);
        }
        let force_user = !p && wb; // LDRT/STRT
        if !p {
            return Ok(MemOp { address: base(e), write: !load, force_user });
        }
        if wb {
            return Err("Only immediate post-indexed writeback is supported".into());
        }
        let address = if u { base(e).wrapping_add(imm) } else { base(e).wrapping_sub(imm) };
        return Ok(MemOp { address, write: !load, force_user: false });
    }
    if (w >> 25) & 7 == 0 && w & 0x90 == 0x90 && w & 0x60 != 0 {
        // LDRH/STRH/LDRSB/LDRSH/LDRD/STRD
        if w & (1 << 22) == 0 {
            return Err("Unsupported register-offset fault address".into());
        }
        let imm = ((w >> 4) & 0xF0) | (w & 0xF);
        let sh = (w >> 5) & 3;
        let write = if load { false } else { sh == 1 || sh == 3 }; // STRH, STRD
        if !p {
            return Ok(MemOp { address: base(e), write, force_user: false });
        }
        if wb {
            return Err("Only immediate post-indexed writeback is supported".into());
        }
        let address = if u { base(e).wrapping_add(imm) } else { base(e).wrapping_sub(imm) };
        return Ok(MemOp { address, write, force_user: false });
    }
    if (w >> 25) & 7 == 4 {
        let count = (w & 0xFFFF).count_ones();
        if count == 0 {
            return Err("Unsupported multiple-transfer operands".into());
        }
        // Capstone: ldmia sp!, {...} = pop; stmdb sp!, {...} = push.
        if rn == 13 && wb && load && !p && u {
            return stack_list(e, count, true, false);
        }
        if rn == 13 && wb && !load && p && !u {
            return stack_list(e, count, false, true);
        }
        if !p && u {
            return multiple(e, rn, count, !load);
        }
        return Err("Fault address decoding supports single loads/stores only (ldm/stm mode)".into());
    }
    Err(format!("Fault address decoding supports single loads/stores only ({w:#010x})"))
}

pub struct Fault {
    pub status: u32,
}

/// Prove translation/domain or AP=1..3 permission faults (armv5.py classify_fault).
pub fn classify_fault(e: &Engine, address: u32, write: Option<bool>, force_user: bool) -> E<Fault> {
    if cp1(e) & 1 == 0 {
        return Err("Cannot classify an abort with MMU disabled".into());
    }
    let l1 = (e.cp15(2, 0, 0, 0) & 0xFFFF_C000) + (address >> 20) * 4;
    let desc = e.read_u32(l1 as u64).map_err(|x| x.to_string())?;
    if desc & 3 == 0 {
        return Ok(Fault { status: 5 });
    }
    let domain = (desc >> 5) & 15;
    let domain_access = (e.cp15(3, 0, 0, 0) >> (domain * 2)) & 3;
    if domain_access == 0 || domain_access == 2 {
        let code = if desc & 3 == 2 { 9 } else { 11 };
        return Ok(Fault { status: code | (domain << 4) });
    }
    let (ap, code);
    if desc & 3 == 1 {
        let l2 = (desc & 0xFFFF_FC00) + ((address >> 12) & 255) * 4;
        let leaf = e.read_u32(l2 as u64).map_err(|x| x.to_string())?;
        if leaf & 3 == 0 {
            return Ok(Fault { status: 7 | ((desc >> 1) & 0xF0) });
        }
        if leaf & 3 != 2 {
            return Err("Permission classification requires a small page or section".into());
        }
        ap = (leaf >> (4 + 2 * ((address >> 10) & 3))) & 3;
        code = 15;
    } else if desc & 3 == 2 {
        ap = (desc >> 10) & 3;
        code = 13;
    } else {
        return Err("Unsupported first-level descriptor".into());
    }
    let Some(write) = write else {
        return Err("Abort is not a supported translation/domain/permission fault".into());
    };
    if domain_access != 1 || ap == 0 {
        return Err("Abort is not a supported translation/domain/permission fault".into());
    }
    let user = force_user || e.reg(uc::REG_CPSR) & 31 == 0x10;
    let denied = user && (ap == 1 || ap == 2 && write);
    if !denied {
        return Err("Page permissions allow the reported access".into());
    }
    Ok(Fault { status: code | (domain << 4) })
}

/// Route UDF (1) / SVC (2) / prefetch (3) / data (4) aborts to the guest vectors.
pub fn enter_exception(e: &Engine, number: u32) -> E<()> {
    let pc = e.reg(uc::REG_PC);
    let old = e.reg(uc::REG_CPSR);
    let control = cp1(e);
    let (mode, mut vector, return_address) = match number {
        2 => (0x13, 8, pc),
        1 => (0x1B, 4, pc + if old & 0x20 != 0 { 2 } else { 4 }),
        3 => {
            let fault = classify_fault(e, pc, Some(false), false)?;
            e.set_cp15(5, 0, 0, 1, fault.status);
            (0x17, 0x0C, pc + 4)
        }
        4 => {
            let op = decode_fault(e, pc, old & 0x20 != 0)?;
            let fault = classify_fault(e, op.address, Some(op.write), op.force_user)?;
            e.set_cp15(5, 0, 0, 0, fault.status);
            e.set_cp15(6, 0, 0, 0, op.address);
            (0x17, 0x10, pc + 8)
        }
        _ => return Err(format!("Unsupported exception index {number}")),
    };
    if control & (1 << 13) != 0 {
        vector += 0xFFFF_0000;
    }
    e.set_reg(uc::REG_CPSR, (old & !0x3F) | mode | 0x80);
    e.set_reg(uc::REG_SPSR, old);
    e.set_reg(uc::REG_LR, return_address);
    e.set_reg(uc::REG_PC, vector);
    Ok(())
}

/// Take an external IRQ before PC; false when IRQs are masked.
pub fn enter_irq(e: &Engine) -> bool {
    let old = e.reg(uc::REG_CPSR);
    if old & 0x80 != 0 {
        return false;
    }
    let pc = e.reg(uc::REG_PC);
    let vector = if cp1(e) & (1 << 13) != 0 { 0xFFFF_0018 } else { 0x18 };
    e.set_reg(uc::REG_CPSR, (old & !0x3F) | 0x12 | 0x80);
    e.set_reg(uc::REG_SPSR, old);
    e.set_reg(uc::REG_LR, pc.wrapping_add(4));
    e.set_reg(uc::REG_PC, vector);
    true
}

/// ARM UDF (cond 1110, 0111 1111 ... 1111 ....) or Thumb UDF (0xDExx).
pub fn is_permanently_undefined(raw: &[u8], thumb: bool) -> bool {
    if thumb {
        return raw.len() >= 2 && raw[1] == 0xDE;
    }
    raw.len() >= 4 && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) & 0xFFF0_00F0 == 0xE7F0_00F0
}
