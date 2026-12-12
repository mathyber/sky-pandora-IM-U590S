//! skyemu: Rust port of the IM-U590S research emulator. The Python emulator in ../emulator stays
//! the reference; every model here must reproduce its device-access trace.

#![allow(dead_code)]
mod armv5;
mod bootstrap;
mod dev;
mod firmware;
mod gui;
mod machine;
mod nand;
mod nv;
mod uc;

use firmware::Firmware;
use std::collections::BTreeSet;
use std::path::PathBuf;
use uc::Engine;

/// RAM hypotheses of the Python full-boot profile (emulator/profiles.py FULL_BOOT.ram_regions).
const FULL_BOOT_RAM: [(u32, u32); 3] = [(0x0010_0000, 0x0010_0000), (0x7000_0000, 0x00C0_0000), (0x9100_0000, 0x00C0_0000)];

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

struct Options {
    limit: u64,
    trace: Option<PathBuf>,
    nv: Option<PathBuf>,
    headless: bool,
    scale: i32,
    realtime: bool,
}

fn build_machine(o: &Options, quiet: bool) -> Result<Box<machine::Machine>, String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let path = Firmware::find_default(&root.join("sky-pandora-sources")).ok_or("IM-U590S_S0189128.pdl not found")?;
    let fw = Firmware::load(&path)?;
    if !quiet {
        println!("firmware {} entry {:#x} (physical {:#x}), {} segments", path.display(), fw.entry_virtual, fw.entry_physical, fw.segments.len());
    }
    let engine = Engine::new_arm926().map_err(|e| e.to_string())?;
    let mut ram: Vec<(u32, u32)> = FULL_BOOT_RAM.to_vec();
    ram.extend(bootstrap::bootinfo_ram(&fw)?);
    map_memory(&engine, &fw, &ram).map_err(|e| e.to_string())?;
    bootstrap::prepare_shared_configuration(&engine, &fw)?;
    let nand = dev::nandctl::NandController::new(nand::build_image(&fw)?);
    let nv = match &o.nv {
        Some(p) if p.exists() => Some(nv::NvOverride::load(p)?),
        _ => None,
    };
    if !quiet {
        println!("nv dump: {}", if nv.is_some() { "loaded" } else { "none" });
    }
    let mut m = machine::Machine::new(engine, &fw, nand, nv, o.limit);
    if let Some(t) = &o.trace {
        m.trace = Some(std::io::BufWriter::new(std::fs::File::create(t).map_err(|e| e.to_string())?));
    }
    m.attach()?;
    if let Ok(pc) = std::env::var("SKYEMU_DEBUG_PC") {
        let pc = u32::from_str_radix(pc.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        extern "C" fn dbg(uc: *mut uc::UcEngine, address: u64, _size: u32, _user: *mut std::ffi::c_void) {
            let e = Engine::from_raw(uc);
            let regs: Vec<String> = (0..13).map(|i| format!("r{i}={:#x}", e.reg(uc::REG_R0 + i))).collect();
            eprintln!("debug {address:#x} {} cpsr={:#x}", regs.join(" "), e.reg(uc::REG_CPSR));
        }
        unsafe { m.e.hook_raw(uc::UC_HOOK_CODE, dbg as *mut std::ffi::c_void, std::ptr::null_mut(), pc as u64, pc as u64).map_err(|e| e.to_string())?; }
    }
    m.e.set_reg(uc::REG_CPSR, 0xD3);
    Ok(m)
}

fn headless(o: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let mut m = build_machine(o, false)?;
    let started = std::time::Instant::now();
    let ptr: *mut machine::Machine = &mut *m;
    let step = 50_000_000;
    loop {
        let target = unsafe { (*ptr).now } / step * step + step;
        let going = unsafe { machine::Machine::run_until(ptr, target) };
        let m = unsafe { &*ptr };
        let s = started.elapsed().as_secs_f64();
        println!("{:>12} instr  {:7.1}s  {:6.1} M/s  irq {}  exc {:?}  halt-skip {}/{}  frames {}",
                 m.now, s, m.now as f64 / s / 1e6, m.irq_entries, m.exceptions, m.halt_skips, m.halt_skipped, m.watch_hits);
        if !going {
            break;
        }
    }
    let m = unsafe { &mut *ptr };
    if let Some(t) = m.trace.as_mut() {
        use std::io::Write;
        t.flush()?;
    }
    println!("stop {} {}", m.stop, m.stop_detail.clone().unwrap_or_default());
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut o = Options { limit: 4_000_000_000, trace: None, nv: Some(root.join("nv_dump.json")), headless: false, scale: 2, realtime: true };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => { o.trace = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--nv" => { o.nv = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--scale" => { o.scale = args[i + 1].parse()?; i += 1; }
            "--no-nv" => o.nv = None,
            "--no-realtime" => o.realtime = false,
            "--headless" => o.headless = true,
            a => { o.limit = a.replace('_', "").parse().map_err(|_| format!("bad argument {a}"))?; o.headless = true; }
        }
        i += 1;
    }
    if o.headless {
        return headless(&o);
    }
    let shared = gui::new_shared();
    let worker_shared = shared.clone();
    let realtime = o.realtime;
    let options = Options { trace: o.trace.clone(), nv: o.nv.clone(), ..o };
    std::thread::spawn(move || gui::emulator_thread(worker_shared, move || build_machine(&options, true), realtime));
    gui::run_window(shared, o.scale);
    Ok(())
}
