//! skyemu: Rust port of the IM-U590S research emulator. The Python emulator in ../emulator stays
//! the reference; every model here must reproduce its device-access trace.

mod firmware;
mod uc;

use firmware::Firmware;
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::path::PathBuf;
use uc::{Engine, UcEngine};

/// RAM hypotheses of the Python full-boot profile (emulator/profiles.py FULL_BOOT.ram_regions).
const FULL_BOOT_RAM: [(u32, u32); 3] = [(0x0010_0000, 0x0010_0000), (0x7000_0000, 0x00C0_0000), (0x9100_0000, 0x00C0_0000)];

#[derive(Default, Debug)]
struct Unmapped {
    access: i32,
    address: u64,
    size: i32,
    value: i64,
    pc: u32,
}

#[derive(Default)]
struct State {
    instructions: u64,
    limit: u64,
    unmapped: Option<Unmapped>,
}

extern "C" fn on_code(uc: *mut UcEngine, _address: u64, _size: u32, user: *mut c_void) {
    let state = unsafe { &mut *(user as *mut State) };
    state.instructions += 1;
    if state.instructions > state.limit {
        state.instructions -= 1;
        Engine::from_raw(uc).stop();
    }
}

extern "C" fn on_invalid(uc: *mut UcEngine, access: i32, address: u64, size: i32, value: i64, user: *mut c_void) -> bool {
    let state = unsafe { &mut *(user as *mut State) };
    let pc = Engine::from_raw(uc).reg(uc::REG_PC);
    state.unmapped = Some(Unmapped { access, address, size, value, pc });
    false
}

/// Map only ELF-described physical memory plus RAM hypotheses, rounded to 4 KiB pages,
/// merging runs of consecutive pages (as emulator/run.py does), then write the payloads.
fn map_memory(engine: &Engine, fw: &Firmware, ram: &[(u32, u32)]) -> Result<(), Box<dyn std::error::Error>> {
    let mut pages = BTreeSet::new();
    for s in &fw.segments {
        let start = s.physical as u64 & !4095;
        let end = (s.physical as u64 + s.memory_size as u64 + 4095) & !4095;
        pages.extend((start..end).step_by(4096));
    }
    for &(start, size) in ram {
        pages.extend((start as u64..start as u64 + size as u64).step_by(4096));
    }
    let ordered: Vec<u64> = pages.into_iter().collect();
    let mut run_start = ordered[0];
    let mut previous = ordered[0];
    for &page in &ordered[1..] {
        if page != previous + 4096 {
            engine.mem_map(run_start, (previous + 4096 - run_start) as usize)?;
            run_start = page;
        }
        previous = page;
    }
    engine.mem_map(run_start, (previous + 4096 - run_start) as usize)?;
    for s in &fw.segments {
        if s.file_size > 0 {
            engine.mem_write(s.physical as u64, fw.payload(s))?;
        }
    }
    for s in &fw.segments {
        let mut check = vec![0u8; s.file_size as usize];
        engine.mem_read(s.physical as u64, &mut check)?;
        if check != fw.payload(s) {
            return Err("Overlapping ELF payloads disagree".into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let limit: u64 = args.get(1).map(|a| a.replace('_', "").parse().expect("limit")).unwrap_or(100_000_000);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("sky-pandora-sources");
    let path = Firmware::find_default(&root).ok_or("IM-U590S_S0189128.pdl not found")?;
    let fw = Firmware::load(&path)?;
    println!("firmware {} entry {:#x} (physical {:#x}), {} segments", path.display(), fw.entry_virtual, fw.entry_physical, fw.segments.len());

    let engine = Engine::new_arm926()?;
    map_memory(&engine, &fw, &FULL_BOOT_RAM)?;
    engine.set_reg(uc::REG_CPSR, 0xD3);

    let state = Box::into_raw(Box::new(State { limit, ..Default::default() }));
    unsafe {
        engine.hook_raw(uc::UC_HOOK_CODE, on_code as *mut c_void, state as *mut c_void, 1, 0)?;
        engine.hook_raw(uc::UC_HOOK_MEM_INVALID, on_invalid as *mut c_void, state as *mut c_void, 1, 0)?;
    }
    let started = std::time::Instant::now();
    let result = engine.start(fw.entry_physical, 0);
    let state = unsafe { Box::from_raw(state) };
    println!("instructions {} in {:.2}s; backend {:?}", state.instructions, started.elapsed().as_secs_f64(), result.err().map(|e| e.to_string()));
    if let Some(u) = &state.unmapped {
        println!("unmapped access={} address={:#x} size={} value={:#x} pc={:#x}", u.access, u.address, u.size, u.value, u.pc);
    }
    Ok(())
}
