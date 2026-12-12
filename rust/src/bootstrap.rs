//! S0189128 shared configuration rebuilt with the original QCSBL/OEMSBL/AMSS code
//! (emulator/bootstrap.py, boot_config + boot_pboot + boot_reset), and the bootinfo RAM pools
//! (emulator/bootinfo.py).
use crate::firmware::Firmware;
use crate::nand::section_directory;
use crate::uc::{self, Engine, MmioRead, MmioWrite, UcEngine};
use std::ffi::c_void;

type E<T> = Result<T, String>;

fn s<T: std::fmt::Display>(e: T) -> String {
    e.to_string()
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn read(e: &Engine, address: u32, n: usize) -> E<Vec<u8>> {
    let mut out = vec![0u8; n];
    e.mem_read(address as u64, &mut out).map_err(s)?;
    Ok(out)
}

fn configuration_table(fw: &Firmware) -> E<Vec<u8>> {
    let dir = section_directory(&fw.data)?;
    let (config, qcsbl) = (&dir["CONFIG"], &dir["QCSBL"]);
    let raw = &fw.data[config.offset..config.offset + 0x550];
    let (load, code_size) = (u32_at(raw, 0x10), u32_at(raw, 0x14));
    if load != 0x40000 || code_size != 0xB084 {
        return Err("Unexpected CONFIG/QCSBL load description".into());
    }
    let code = &fw.data[qcsbl.offset + 0x800..qcsbl.offset + 0x800 + code_size as usize];
    let e = Engine::new_arm926().map_err(s)?;
    e.mem_map(0x40000, 0x20000).map_err(s)?;
    e.mem_write(load as u64, code).map_err(s)?;
    e.mem_map(0x10_0000, 0x1000).map_err(s)?;
    e.mem_write(0x10_0000, raw).map_err(s)?;
    e.mem_map(0x20_0000, 0x2000).map_err(s)?;
    e.mem_write(0x20_0000, &0x10_0000u32.to_le_bytes()).map_err(s)?;
    e.mem_write(0x4B084, &0x4B104u32.to_le_bytes()).map_err(s)?;
    e.set_reg(uc::REG_R0, 0x20_0000);
    e.set_reg(uc::REG_SP, 0x20_1000);
    e.set_reg(uc::REG_LR, 0x50000);
    e.set_reg(uc::REG_CPSR, 0xD3);
    e.start_until(0x40460, 0x50000, 50000).map_err(s)?;
    if e.reg(uc::REG_PC) != 0x50000 {
        return Err("Original QCSBL config parser did not return within budget".into());
    }
    let table = read(&e, 0x4B104, 0x630)?;
    if u32_at(&table, 0) != 1 {
        return Err("QCSBL did not mark the configuration initialized".into());
    }
    Ok(table)
}

fn progressive_boot_table(fw: &Firmware) -> E<Vec<u8>> {
    let qcsbl = &section_directory(&fw.data)?["QCSBL"];
    let code = &fw.data[qcsbl.offset + 0x800..qcsbl.offset + 0x800 + 0xB084];
    let e = Engine::new_arm926().map_err(s)?;
    e.mem_map(0x40000, 0x20000).map_err(s)?;
    e.mem_write(0x40000, code).map_err(s)?;
    e.mem_map(0x10_0000, 0x2000).map_err(s)?;
    e.mem_write(0x10_0000, &fw.data[fw.base..fw.base + 0x2000]).map_err(s)?;
    e.mem_map(0x20_0000, 0x2000).map_err(s)?;
    e.mem_write(0x4AF98, &0x4BF48u32.to_le_bytes()).map_err(s)?;
    e.mem_write(0x4B088 + 0x58, &0x10_0000u32.to_le_bytes()).map_err(s)?;
    e.set_reg(uc::REG_R0, 0x10_0000);
    e.set_reg(uc::REG_R0 + 1, 1);
    e.set_reg(uc::REG_SP, 0x20_1000);
    e.set_reg(uc::REG_LR, 0x50000);
    e.set_reg(uc::REG_CPSR, 0xD3);
    e.start_until(0x41D00, 0x50000, 50000).map_err(s)?;
    if e.reg(uc::REG_PC) != 0x50000 || e.reg(uc::REG_R0) != 1 {
        return Err("Original QCSBL progressive block builder did not succeed".into());
    }
    let table = read(&e, 0x4BF48, 0x8994)?;
    let header = [u32_at(&table, 0), u32_at(&table, 4), u32_at(&table, 8), u32_at(&table, 12), u32_at(&table, 16)];
    if header != [0xEFBE_ADDE, 0x9876_5432, 5, fw.segments.len() as u32, fw.entry_virtual] {
        return Err("Progressive header does not match the input ELF".into());
    }
    Ok(table)
}

extern "C" fn reset_read(_uc: *mut UcEngine, offset: u64, size: u32, user: *mut c_void) -> u64 {
    let reads = unsafe { &mut *(user as *mut Vec<(u64, u32)>) };
    reads.push((offset, size));
    0
}
extern "C" fn reset_write(uc: *mut UcEngine, _offset: u64, _size: u32, _value: u64, user: *mut c_void) {
    let reads = unsafe { &mut *(user as *mut Vec<(u64, u32)>) };
    reads.push((u64::MAX, 0)); // any write is unexpected
    Engine::from_raw(uc).stop();
}

fn reset_boot_table(fw: &Firmware) -> E<Vec<u8>> {
    let section = &section_directory(&fw.data)?["OEMSBL"];
    let raw = &fw.data[section.offset..section.offset + section.size];
    // Each PDL flash block has an 0x800-byte prefix outside the linked code.
    let mut code = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        code.extend_from_slice(&raw[(i + 0x800).min(raw.len())..(i + 0x20000).min(raw.len())]);
        i += 0x20000;
    }
    let e = Engine::new_arm926().map_err(s)?;
    for (a, n) in [(0x60000u64, 0x80000usize), (0x0AA0_0000, 0x1000), (0x0ACD_E000, 0x1000), (0x10_0000, 0x10000), (0x20_0000, 0x2000)] {
        e.mem_map(a, n).map_err(s)?;
    }
    e.mem_write(0x60000, &code).map_err(s)?;
    let mut reads: Box<Vec<(u64, u32)>> = Box::default();
    unsafe {
        e.mmio_map(0x8000_5000, 0x1000, reset_read as MmioRead, reset_write as MmioWrite, &mut *reads as *mut _ as *mut c_void)
            .map_err(s)?;
    }
    for (address, args) in [(0x6AD70u32, vec![0x10_0000u32, 0x10000]), (0x941C8, vec![])] {
        e.set_reg(uc::REG_CPSR, 0xD3);
        for i in 0..4 {
            e.set_reg(uc::REG_R0 + i as i32, args.get(i).copied().unwrap_or(0));
        }
        e.set_reg(uc::REG_SP, 0x20_1000);
        e.set_reg(uc::REG_LR, 0x20_2000);
        e.start_until(address, 0x20_2000, 10000).map_err(s)?;
        if e.reg(uc::REG_PC) != 0x20_2000 {
            return Err("Original OEMSBL reset creator did not return".into());
        }
    }
    if reads.len() != 1 || reads[0] != (0x418, 4) {
        return Err(format!("Unexpected OEMSBL reset register accesses {reads:?}"));
    }
    let payload = e.read_u32(0x0ACD_EB38).map_err(s)?;
    if !(0x10_0010..=0x10_FFF4).contains(&payload) {
        return Err("Reset payload outside isolated shared region".into());
    }
    let header = read(&e, payload - 16, 16)?;
    if [u32_at(&header, 0), u32_at(&header, 4), u32_at(&header, 8), u32_at(&header, 12)] != [0xA1B2_C3E2, 0x1C, 0xABCD_EF00, 0x1C] {
        return Err("Unexpected OEMSBL reset segment/header".into());
    }
    read(&e, payload, 12)
}

/// boot_shared_seg_* calls in the main engine; the CPU context is restored afterwards.
pub fn prepare_shared_configuration(e: &Engine, fw: &Firmware) -> E<()> {
    let table = configuration_table(fw)?;
    let (scratch, shared, shared_size) = (0x7FFF_0000u32, 0x032D_C000u32, 0xB000u32);
    let context = e.context_save().map_err(s)?;
    e.mem_map(scratch as u64, 0x10000).map_err(s)?;
    let sentinel = scratch + 0xFF00;
    let output = scratch + 0x100;
    let call = |address: u32, args: &[u32]| -> E<u32> {
        e.set_reg(uc::REG_CPSR, 0xD3);
        for i in 0..4 {
            e.set_reg(uc::REG_R0 + i as i32, args.get(i).copied().unwrap_or(0));
        }
        e.set_reg(uc::REG_SP, scratch + 0xE000);
        e.set_reg(uc::REG_LR, sentinel | 1);
        e.start_until(address | 1, sentinel, 50000).map_err(s)?;
        if e.reg(uc::REG_PC) != sentinel {
            return Err(format!("AMSS bootstrap helper {address:#x} did not return"));
        }
        Ok(e.reg(uc::REG_R0))
    };
    let result = (|| -> E<()> {
        call(0x0214_54DA, &[shared, shared_size])?;
        call(0x0214_5604, &[8, 0x644, 0, output])?;
        let segment = e.read_u32(output as u64).map_err(s)?;
        if !(shared..=shared + shared_size - 0x644).contains(&segment) {
            return Err("Shared config allocation outside its reserved region".into());
        }
        e.mem_write((segment + 0x10) as u64, &0x103B_5D7Fu32.to_le_bytes()).map_err(s)?;
        e.mem_write((segment + 0x14) as u64, &table).map_err(s)?;
        let status = call(0x0214_55B4, &[8, output])?;
        if status != 0 || e.read_u32(output as u64).map_err(s)? != segment {
            return Err("Original AMSS lookup rejected reconstructed config".into());
        }
        for (id, data) in [(9u32, progressive_boot_table(fw)?), (14, reset_boot_table(fw)?)] {
            call(0x0214_5604, &[id, data.len() as u32 + 0x10, 0, output])?;
            let segment = e.read_u32(output as u64).map_err(s)?;
            if !(shared..=shared + shared_size - data.len() as u32 - 0x10).contains(&segment) {
                return Err(format!("Segment {id} allocation outside shared memory"));
            }
            e.mem_write((segment + 0x10) as u64, &data).map_err(s)?;
            let status = call(0x0214_55B4, &[id, output])?;
            if status != 0 || e.read_u32(output as u64).map_err(s)? != segment {
                return Err(format!("Original AMSS lookup rejected segment {id}"));
            }
        }
        Ok(())
    })();
    e.context_restore(&context).map_err(s)?;
    e.mem_unmap(scratch as u64, 0x10000).map_err(s)?;
    result
}

/// RAM pools of the v7 Iguana bootinfo stream: INIT_MEM, physical pool 2, scrubbed MAP backing.
pub fn bootinfo_ram(fw: &Firmware) -> E<Vec<(u32, u32)>> {
    let mut marker = Vec::new();
    for w in [0x0001_0010u32, 0x1960_021D, 7, 0] {
        marker.extend_from_slice(&w.to_le_bytes());
    }
    let mut candidates = Vec::new();
    for seg in &fw.segments {
        let payload = fw.payload(seg);
        if let Some(at) = payload.windows(16).position(|w| w == marker.as_slice()) {
            candidates.push((seg.offset + at, seg.offset + seg.file_size as usize));
        }
    }
    if candidates.len() != 1 {
        return Err("Expected a unique v7 bootinfo header in file-backed ELF segments".into());
    }
    let (mut position, end) = candidates[0];
    let mut ram = Vec::new();
    let mut add = |start: u32, last: u32| -> E<()> {
        if start > last || start % 4096 != 0 || (last as u64 + 1) % 4096 != 0 {
            return Err("Bootinfo RAM must have page-aligned inclusive bounds".into());
        }
        ram.push((start, last - start + 1));
        Ok(())
    };
    loop {
        if position + 4 > end {
            return Err("Missing bootinfo END within ELF segment".into());
        }
        let header = u32_at(&fw.data, position);
        let (opcode, size) = (header >> 16, (header & 0xFFFF) as usize);
        if size < 4 || size % 4 != 0 || position + size > end {
            return Err(format!("Invalid bootinfo record at {position:#x}"));
        }
        let word = |i: usize| u32_at(&fw.data, position + 4 + 4 * i);
        match opcode {
            17 => add(word(2), word(3))?,
            6 if word(0) == 2 => add(word(1), word(2))?,
            9 if word(3) == 1 => add(word(2), word(2) + word(1) - 1)?,
            _ => {}
        }
        position += size;
        if opcode == 2 {
            break;
        }
    }
    Ok(ram)
}
