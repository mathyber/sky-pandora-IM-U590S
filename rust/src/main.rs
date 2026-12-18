//! skyemu: Rust port of the IM-U590S research emulator. The Python emulator in ../emulator stays
//! the reference; every model here must reproduce its device-access trace.

#![allow(dead_code)]
mod armv5;
mod bootstrap;
mod dev;
mod efs;
mod firmware;
mod gui;
mod machine;
mod nand;
mod nv;
mod snap;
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
    scale: Option<f64>,
    realtime: bool,
    turbo: bool,
    taps: Vec<(u64, i32, i32)>,
    /// Headless power-key holds (at, milliseconds).
    power: Vec<(u64, u64)>,
    /// UIM probe card (hypothesis, off by default).
    uim_card: bool,
    uim_imsi: Option<String>,
    /// Card model on with an empty slot (--no-sim; the window's SIM switch off at boot).
    no_sim: bool,
    /// Headless: guest virtual ranges to print as words at the end.
    dumps: Vec<(u32, u32)>,
    png: Option<PathBuf>,
    /// Snapshot file for --load, --save-at and the window's F5 / F9.
    snapshot: PathBuf,
    load: bool,
    /// Window: start from reset even when the snapshot file exists.
    boot: bool,
    save_at: Option<u64>,
    /// Memory card in the slot (--sd-card; the card model is a hypothesis under construction).
    sd_card: bool,
    /// Bluetooth controller behind UART1DM (docs/BLUETOOTH_RU.md).
    bluetooth: bool,
    sd_image: Option<PathBuf>,
    /// Firmware PDL (--firmware); the reference S0189128 when absent.
    firmware: Option<PathBuf>,
    /// PMIC RTC from the host clock (window default; headless --host-time; never with --exact).
    host_time: bool,
    /// Host file jobs on the internal file system (--efs-put/-get/-mkdir/-ls).
    efs_jobs: Vec<efs::EfsJob>,
}

#[repr(C)]
#[derive(Default)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}
#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(time: *mut SystemTime);
}

/// RTC value that makes the phone show the host's local time. The firmware reads the PMIC
/// seconds counter from the GPS epoch (1980-01-06 00:00) and shows it at UTC+9: with the counter
/// at 0 the home screen reads 01/06 09:00. So: local wall time - 9 h - GPS epoch.
fn host_rtc_seconds() -> u32 {
    let mut t = SystemTime::default();
    unsafe { GetLocalTime(&mut t) };
    // Days from 1970-01-01 (proleptic Gregorian, H. Hinnant's days_from_civil).
    let (y, m, d) = (t.year as i64 - if t.month <= 2 { 1 } else { 0 }, t.month as i64, t.day as i64);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let local = days * 86_400 + t.hour as i64 * 3600 + t.minute as i64 * 60 + t.second as i64;
    (local - 9 * 3600 - 315_964_800).max(0) as u32
}

/// The reference image: S0189128 under sky-pandora-sources.
fn reference_firmware() -> Option<PathBuf> {
    Firmware::find_default(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("sky-pandora-sources"))
}

/// `firmware` overrides `o.firmware` (the window's firmware picker).
fn build_machine(o: &Options, quiet: bool, firmware: Option<&std::path::Path>) -> Result<Box<machine::Machine>, String> {
    let reference = reference_firmware();
    let path = firmware.map(|p| p.to_path_buf()).or_else(|| o.firmware.clone()).or_else(|| reference.clone())
        .ok_or("IM-U590S_S0189128.pdl not found (pass --firmware)")?;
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
    // A modified image: compare the hook sites with the reference and switch off changed ones.
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let same_file = reference.as_ref().is_some_and(|r| std::fs::canonicalize(r).ok() == std::fs::canonicalize(&path).ok());
    m.firmware_note = if same_file {
        format!("Прошивка: {name} (эталон)")
    } else {
        match reference.as_ref().map(|r| Firmware::load(r)) {
            Some(Ok(r)) if r.tag() == fw.tag() => format!("Прошивка: {name} (совпадает с эталоном)"),
            Some(Ok(r)) => {
                let off = m.disable_changed_sites(&fw, &r);
                if !quiet {
                    for line in &off {
                        println!("firmware: hook off: {line}");
                    }
                }
                format!("Прошивка: {name} (изменённая, хуков отключено: {})", off.len())
            }
            _ => format!("Прошивка: {name} (эталона нет: хуки не проверены)"),
        }
    };
    if !quiet {
        println!("{}", m.firmware_note);
    }
    if let Some(t) = &o.trace {
        m.trace = Some(std::io::BufWriter::new(std::fs::File::create(t).map_err(|e| e.to_string())?));
    }
    m.turbo = o.turbo;
    if o.uim_card {
        m.insert_probe_card();
    }
    if let Some(imsi) = &o.uim_imsi {
        m.set_probe_imsi(imsi)?;
    }
    if o.no_sim {
        m.set_sim(false);
    }
    if o.sd_card {
        m.insert_memory_card(o.sd_image.clone());
    }
    if o.bluetooth {
        m.enable_bluetooth();
    }
    if o.host_time && o.turbo {
        m.set_rtc(host_rtc_seconds());
    }
    m.efs_jobs = o.efs_jobs.iter().cloned().collect();
    if let Some(path) = std::env::var_os("SKYEMU_COVER") {
        let file = std::fs::File::create(&path).map_err(|e| format!("SKYEMU_COVER: {e}"))?;
        m.coverage = Some((Default::default(), file));
    }
    m.attach()?;
    // SKYEMU_DEBUG_PC=addr[,addr...]: print registers (and ASCII strings they point at) there.
    if let Ok(list) = std::env::var("SKYEMU_DEBUG_PC") {
        extern "C" fn dbg(uc: *mut uc::UcEngine, address: u64, _size: u32, _user: *mut std::ffi::c_void) {
            let e = Engine::from_raw(uc);
            let regs: Vec<String> = (0..13).map(|i| format!("r{i}={:#x}", e.reg(uc::REG_R0 + i))).collect();
            eprintln!("debug {address:#x} {} lr={:#x} cpsr={:#x}", regs.join(" "), e.reg(uc::REG_LR), e.reg(uc::REG_CPSR));
            for i in 0..4 {
                let v = e.reg(uc::REG_R0 + i);
                if let Ok(raw) = dev::GuestMem::read_virt(&mut machine::Mem(&e), v, 80) {
                    let text: String = raw.iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
                    if text.len() >= 4 && text.chars().all(|c| (' '..='~').contains(&c)) {
                        eprintln!("  r{i} -> {text:?}");
                    }
                }
            }
        }
        for pc in list.split(',') {
            let pc = u32::from_str_radix(pc.trim().trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
            unsafe { m.e.hook_raw(uc::UC_HOOK_CODE, dbg as *mut std::ffi::c_void, std::ptr::null_mut(), pc as u64, pc as u64).map_err(|e| e.to_string())?; }
        }
    }
    // SKYEMU_DUMP=pc:addr:len[,...]: hex dump of guest virtual memory each time pc runs.
    if let Ok(list) = std::env::var("SKYEMU_DUMP") {
        extern "C" fn dump(uc: *mut uc::UcEngine, address: u64, _size: u32, user: *mut std::ffi::c_void) {
            let e = Engine::from_raw(uc);
            let (pc, a, n) = unsafe { *(user as *const (u32, u32, u32)) };
            if address as u32 != pc { return; }
            match dev::GuestMem::read_virt(&mut machine::Mem(&e), a, n as usize) {
                Ok(raw) => for (i, row) in raw.chunks(16).enumerate() {
                    let words: Vec<String> = row.chunks(4).map(|w| format!("{:08x}", u32::from_le_bytes([w[0], w[1], w.get(2).copied().unwrap_or(0), w.get(3).copied().unwrap_or(0)]))).collect();
                    eprintln!("dump {:#010x}: {}", a + 16 * i as u32, words.join(" "));
                },
                Err(err) => eprintln!("dump {a:#x}: {err:?}"),
            }
        }
        for item in list.split(',') {
            let f: Vec<u32> = item.split(':').map(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap()).collect();
            let user = Box::into_raw(Box::new((f[0], f[1], f[2])));
            unsafe { m.e.hook_raw(uc::UC_HOOK_CODE, dump as *mut std::ffi::c_void, user as *mut std::ffi::c_void, f[0] as u64, f[0] as u64).map_err(|e| e.to_string())?; }
        }
    }
    // SKYEMU_DUMPFILE=pc:addr:len:prefix[;...]: each time pc runs, write guest virtual memory to
    // prefix.N.bin (N counts hits). addr and len are hex numbers or registers r0..r12, sp, lr,
    // optionally with +hex (r1+10).
    if let Ok(list) = std::env::var("SKYEMU_DUMPFILE") {
        struct Job { pc: u32, addr: String, len: String, prefix: String, hits: u32 }
        fn value(e: &Engine, s: &str) -> u32 {
            let (base, add) = s.split_once('+').map(|(b, a)| (b, u32::from_str_radix(a, 16).unwrap_or(0))).unwrap_or((s, 0));
            let v = match base {
                "sp" => e.reg(uc::REG_SP),
                "lr" => e.reg(uc::REG_LR),
                r if r.starts_with('r') && r[1..].parse::<i32>().is_ok() => e.reg(uc::REG_R0 + r[1..].parse::<i32>().unwrap()),
                h => u32::from_str_radix(h.trim_start_matches("0x"), 16).unwrap_or(0),
            };
            v.wrapping_add(add)
        }
        extern "C" fn dumpfile(uc: *mut uc::UcEngine, address: u64, _size: u32, user: *mut std::ffi::c_void) {
            let e = Engine::from_raw(uc);
            let job = unsafe { &mut *(user as *mut Job) };
            if address as u32 != job.pc { return; }
            let (a, n) = (value(&e, &job.addr), value(&e, &job.len).min(64 << 20));
            let path = format!("{}.{}.bin", job.prefix, job.hits);
            job.hits += 1;
            match dev::GuestMem::read_virt(&mut machine::Mem(&e), a, n as usize) {
                Ok(raw) => {
                    let _ = std::fs::write(&path, &raw);
                    eprintln!("dumpfile {:#x}: {a:#x}+{n:#x} -> {path}", job.pc);
                }
                Err(err) => eprintln!("dumpfile {:#x}: {a:#x}+{n:#x}: {err:?}", job.pc),
            }
        }
        for item in list.split(';') {
            let f: Vec<&str> = item.splitn(4, ':').collect();
            if f.len() != 4 { return Err(format!("SKYEMU_DUMPFILE item {item}: need pc:addr:len:prefix").into()); }
            let pc = u32::from_str_radix(f[0].trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
            let user = Box::into_raw(Box::new(Job { pc, addr: f[1].into(), len: f[2].into(), prefix: f[3].into(), hits: 0 }));
            unsafe { m.e.hook_raw(uc::UC_HOOK_CODE, dumpfile as *mut std::ffi::c_void, user as *mut std::ffi::c_void, pc as u64, pc as u64).map_err(|e| e.to_string())?; }
        }
    }
    // SKYEMU_WATCH=addr[,addr...]: print pc, lr and the value of guest writes there.
    if let Ok(list) = std::env::var("SKYEMU_WATCH") {
        extern "C" fn watch(uc: *mut uc::UcEngine, _kind: i32, address: u64, size: i32, value: i64, _user: *mut std::ffi::c_void) {
            let e = Engine::from_raw(uc);
            eprintln!("watch write {address:#x}/{size} = {value:#x} pc={:#x} lr={:#x}", e.reg(uc::REG_PC), e.reg(uc::REG_LR));
        }
        for a in list.split(',') {
            let a = u32::from_str_radix(a.trim().trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
            unsafe { m.e.hook_raw(uc::UC_HOOK_MEM_WRITE, watch as *mut std::ffi::c_void, std::ptr::null_mut(), a as u64, a as u64).map_err(|e| e.to_string())?; }
        }
    }
    m.e.set_reg(uc::REG_CPSR, 0xD3);
    Ok(m)
}

fn headless(o: &Options) -> Result<(), Box<dyn std::error::Error>> {
    let mut m = build_machine(o, false, None)?;
    let shared = gui::new_shared();
    let watch_shared = shared.clone();
    m.on_watch = Some(Box::new(move |e: &Engine, _now| {
        if gui::capture_frame(e, &watch_shared).is_err() {
            watch_shared.lock().unwrap().frame_errors += 1;
        }
    }));
    let mut taps = o.taps.clone();
    taps.sort();
    let started = std::time::Instant::now();
    if o.load {
        println!("{}", gui::load_snapshot_file(&mut m, &shared, &o.snapshot)?);
    }
    let mut save_at = o.save_at;
    let mut power = o.power.clone();
    power.sort();
    let ptr: *mut machine::Machine = &mut *m;
    let step = 50_000_000;
    loop {
        let now = unsafe { (*ptr).now };
        let mut target = now / step * step + step;
        if let Some(t) = taps.first() {
            target = target.min(t.0.max(now + 1));
        }
        if let Some(at) = save_at {
            target = target.min(at.max(now + 1));
        }
        if let Some(p) = power.first() {
            target = target.min(p.0.max(now + 1));
        }
        let going = unsafe { machine::Machine::run_until(ptr, target) };
        let m = unsafe { &mut *ptr };
        while let Some(&(at, ms)) = power.first() {
            if m.now < at {
                break;
            }
            power.remove(0);
            m.power.at = m.now + 1;
            m.power.release = m.now + 1 + ms * 32768 * 4096 / 1000;
            println!("power key held {ms} ms at {}", m.now);
        }
        if save_at.is_some_and(|at| m.now >= at) {
            save_at = None;
            println!("{}", gui::save_snapshot_file(m, &shared, &o.snapshot)?);
        }
        while let Some(&(at, x, y)) = taps.first() {
            if m.now < at {
                break;
            }
            taps.remove(0);
            match gui::read_calibration(&m.e) {
                Some(c) => {
                    let raw = gui::screen_to_raw(&c, x, y);
                    println!("tap ({x}, {y}) -> raw {raw:?} at {}", m.now);
                    gui::apply_input(m, gui::Input::Tap(raw, gui::End::None));
                }
                None => println!("tap ({x}, {y}) skipped: no calibration yet at {}", m.now),
            }
        }
        if m.now % step < target % step || !going || m.now >= target && target % step == 0 {
            let s = started.elapsed().as_secs_f64();
            println!("{:>12} instr  {:7.1}s  {:6.1} M/s  irq {}  exc {:?}  halt-skip {}/{}  frames {}  lcd {}  pc {:#x} cpsr {:#x}",
                     m.now, s, m.now as f64 / s / 1e6, m.irq_entries, m.exceptions, m.halt_skips, m.halt_skipped, m.watch_hits, if m.display_on { "on" } else { "off" }, m.e.reg(uc::REG_PC), m.e.reg(uc::REG_CPSR));
        }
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
    for &(address, len) in &o.dumps {
        match dev::GuestMem::read_virt(&mut machine::Mem(&m.e), address, len as usize) {
            Ok(raw) => {
                for (i, chunk) in raw.chunks(16).enumerate() {
                    let words: Vec<String> = chunk.chunks(4).map(|w| format!("{:08x}", u32::from_le_bytes([w[0], *w.get(1).unwrap_or(&0), *w.get(2).unwrap_or(&0), *w.get(3).unwrap_or(&0)]))).collect();
                    println!("dump {:08x}: {}", address as usize + i * 16, words.join(" "));
                }
            }
            Err(e) => println!("dump {address:#x}: {}", e.0),
        }
    }
    if let Some(a) = &m.guest_assert {
        println!("guest assert: {a}");
    }
    if o.uim_card || o.no_sim {
        println!("uim log: {} entries", m.uim_log().len());
    }
    if o.sd_card {
        println!("memory card: {} commands", m.memory_card_log().len());
    }
    if o.bluetooth {
        println!("bluetooth: {} log entries", m.bluetooth_log().len());
    }
    if let Some(png) = &o.png {
        let s = shared.lock().unwrap();
        gui::write_png(png, gui::PANEL.0, gui::PANEL.1, &s.frame)?;
        println!("frame -> {} ({} frames, {} errors)", png.display(), s.frames, s.frame_errors);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut o = Options { limit: 1 << 60, trace: None, nv: Some(root.join("nv_dump.json")), headless: false, scale: None, realtime: true, turbo: false, taps: Vec::new(), power: Vec::new(), dumps: Vec::new(), uim_card: false, uim_imsi: None, no_sim: false, sd_card: false, bluetooth: false, sd_image: None, firmware: None, host_time: false, efs_jobs: Vec::new(), png: None,
                         snapshot: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("snapshots").join("quick.snap"), load: false, boot: false, save_at: None };
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => { o.trace = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--nv" => { o.nv = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--scale" => { o.scale = Some(args[i + 1].parse()?); i += 1; }
            "--no-nv" => o.nv = None,
            "--no-realtime" => o.realtime = false,
            "--headless" => o.headless = true,
            "--turbo" => o.turbo = true,
            "--exact" => o.turbo = false,
            "--snapshot" => { o.snapshot = PathBuf::from(&args[i + 1]); i += 1; }
            "--load" => o.load = true,
            "--boot" => o.boot = true,
            "--save-at" => { o.save_at = Some(args[i + 1].replace('_', "").parse()?); i += 1; }
            "--png" => { o.png = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--uim-card" => o.uim_card = true,
            "--uim-imsi" => {
                let imsi = args.get(i + 1).ok_or("--uim-imsi requires 15 digits")?;
                if imsi.len() != 15 || !imsi.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("--uim-imsi requires exactly 15 ASCII digits".into());
                }
                o.uim_imsi = Some(imsi.clone());
                o.uim_card = true;
                o.boot = true;
                i += 1;
            }
            "--host-time" => o.host_time = true,
            "--sd-card" => o.sd_card = true,
            "--sd-image" => {
                o.sd_card = true;
                o.sd_image = Some(PathBuf::from(args.get(i + 1).ok_or("--sd-image needs a file")?));
                i += 1;
            }
            "--efs-put" | "--efs-get" | "--efs-mkdir" | "--efs-ls" => {
                let value = args.get(i + 1).ok_or_else(|| format!("{} needs a value", args[i]))?;
                o.efs_jobs.push(efs::EfsJob::parse(&args[i], value)?);
                i += 1;
            }
            "--firmware" => { o.firmware = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "--no-sim" => o.no_sim = true,
            "--no-sd-card" => o.sd_card = false,
            "--bluetooth" => o.bluetooth = true,
            "--no-bluetooth" => o.bluetooth = false,
            "--no-host-time" => o.host_time = false,
            "--dump" => {
                let f: Vec<u32> = args[i + 1].split(':').map(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0)).collect();
                o.dumps.push((f[0], f[1]));
                i += 1;
            }
            "--power" => {
                let f: Vec<u64> = args[i + 1].split(':').map(|v| v.replace('_', "").parse().unwrap_or(0)).collect();
                o.power.push((f[0], f[1]));
                i += 1;
            }
            "--tap" => {
                let f: Vec<u64> = args[i + 1].split(':').map(|v| v.replace('_', "").parse().unwrap_or(0)).collect();
                o.taps.push((f[0], f[1] as i32, f[2] as i32));
                i += 1;
            }
            a => { o.limit = a.replace('_', "").parse().map_err(|_| format!("bad argument {a}"))?; o.headless = true; }
        }
        i += 1;
    }
    if o.uim_imsi.is_some() && (o.load || o.no_sim) {
        return Err("--uim-imsi requires a fresh boot with a card (no --load or --no-sim)".into());
    }
    if o.headless {
        return headless(&o);
    }
    if !args.iter().any(|a| a == "--exact") {
        o.turbo = true;
    }
    if !args.iter().any(|a| a == "--no-host-time") {
        o.host_time = true;
    }
    // The window starts with the SIM card in the slot unless --no-sim (button 6 flips it), and
    // with a formatted memory card unless --no-sd-card (button 7 flips it).
    o.uim_card = true;
    if !args.iter().any(|a| a == "--no-sd-card") {
        o.sd_card = true;
    }
    // A panic in the window procedure aborts the process: keep its message in a log file.
    std::panic::set_hook(Box::new(|info| {
        let path = std::env::temp_dir().join("skyemu-panic.log");
        let _ = std::fs::write(&path, format!("{info}\n{}", std::backtrace::Backtrace::force_capture()));
        eprintln!("{info}");
    }));
    let shared = gui::new_shared();
    let worker_shared = shared.clone();
    let realtime = o.realtime;
    // The window starts from the snapshot when there is one (F5 makes it), unless --boot.
    let (snapshot, load) = (o.snapshot.clone(), o.load || (!o.boot && o.snapshot.exists()));
    let options = Options { trace: o.trace.clone(), nv: o.nv.clone(), taps: Vec::new(), png: None, snapshot: o.snapshot.clone(), ..o };
    std::thread::spawn(move || gui::emulator_thread(worker_shared, move |firmware: Option<&std::path::Path>| build_machine(&options, true, firmware), realtime, snapshot, load));
    gui::run_window(shared, o.scale);
    Ok(())
}
