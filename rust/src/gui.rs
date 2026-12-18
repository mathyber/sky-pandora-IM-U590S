//! Native Win32 window for the Rust emulator (the Rust counterpart of emulator/viewer.py in
//! ui-fastpath mode): MDP source preview, jewel-box pad with the dot LEDs, side keys, power key,
//! camera cover switch. The emulator runs in its own thread with realtime pacing; inputs are
//! queued like viewer.py does (queue_tap / queue_key / queue_power at the next tick).
use crate::dev::GuestMem;
use crate::machine::{Machine, Mem, NEVER};
use crate::uc::{self, Engine};
use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const PANEL: (usize, usize) = (240, 400);
const PAD_Y: (i32, i32) = (430, 579);
const PAD_HEIGHT: i32 = 26 * 5 + 8;
/// Schematic body around the screen and the pad (front view, user manual p. 17 and the photos):
/// gutters hold the side-key captions, bezels the earpiece and the front camera.
const GUTTER: i32 = 150;
const BEZEL_SIDE: i32 = 16;
const BEZEL_TOP: i32 = 54;
const BEZEL_BOTTOM: i32 = 22;
/// Screen top and bottom as fractions of the real body height (user manual p. 17, photo 01.jpg).
const REAL_SCREEN: (f64, f64) = (0.147, 0.705);
const SWIPE_MIN_PIXELS: i32 = 8;
const GESTURE_POINTS: usize = 32;
const CALIBRATION: u32 = 0x068E_C734;
const RAW_MAX: i64 = 0xFFF;
const COUNTER_SCALE: u64 = 4096;
const TAP_MS: u64 = 80;
const SWIPE_MS: u64 = 300;
const GESTURE_MS: u64 = 900;
const KEY_MS: u64 = 150;
const TICK: u64 = 1_000_000;
const BACKGROUND: u32 = 0x18_1820;

fn hold(ms: u64) -> u64 {
    ms * 32768 * COUNTER_SCALE / 1000
}

#[derive(Clone, Debug)]
pub enum End {
    None,
    Point(u32, u32),
    Path(Vec<(u32, u32)>),
}
#[derive(Clone, Debug)]
pub enum Input {
    Tap((u32, u32), End),
    Key(u32),
    Power,
    Cover,
    /// Save / load the snapshot file (handled by the emulator thread).
    Save,
    Load,
    /// SIM switch: the card sits under the battery, so this restarts the phone with the slot
    /// state flipped (power off, swap, power on).
    Sim,
    /// Memory card switch: also under the battery, restarts the same way.
    MemoryCard,
    /// Boot another firmware file (picked in the window).
    Firmware(std::path::PathBuf),
    /// Held input from the window: pressed until the matching Up (at least TAP_MS / KEY_MS).
    TouchDown((u32, u32)),
    TouchMove((u32, u32)),
    TouchUp,
    KeyDown(u32),
    KeyUp,
    PowerDown,
    PowerUp,
}

pub struct Shared {
    pub frame: Vec<u32>,
    pub frames: u64,
    pub frame_errors: u64,
    pub leds: Vec<[u8; 3]>,
    pub now: u64,
    pub calibration: Option<[i64; 7]>,
    pub inputs: Vec<Input>,
    pub last_tap: Option<(u64, u32, u32)>,
    pub stop: Option<String>,
    pub quit: bool,
    pub dirty: bool,
    pub started: Instant,
    pub guest_seconds: f64,
    /// Last snapshot message from the emulator thread.
    pub note: Option<String>,
    /// The firmware turned the LCD off (disp_off) / locked touch (Hold).
    pub display_on: bool,
    pub touch_hold: bool,
    pub guest_assert: Option<String>,
    /// SIM card in the slot (the running machine's state).
    pub sim: bool,
    /// Memory card in the slot.
    pub memory_card: bool,
    /// Firmware file and its check against the reference.
    pub firmware_note: String,
}

/// run.py/mdp_preview.py capture_frame: the RGB565 MDPIMG source at mdp_disp_update(r0).
pub fn capture_frame(e: &Engine, shared: &Mutex<Shared>) -> Result<(), String> {
    let mut mem = Mem(e);
    let descriptor = e.reg(uc::REG_R0);
    let raw = mem.read_virt(descriptor, 48).map_err(|u| u.0)?;
    let w: Vec<u32> = (0..12).map(|i| u32::from_le_bytes(raw[4 * i..4 * i + 4].try_into().unwrap())).collect();
    let (destination, fmt, source, chroma, stride, x1, x2, y1, y2, dx, dy, flags) = (w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11]);
    if destination != 0 || fmt != 0 || chroma != 0 || (flags != 0x1000 && flags != 0x300) {
        return Err("Unsupported MDP preview destination, format or operation".into());
    }
    if !(x1 <= x2 && x2 < stride && stride <= 240 && y1 <= y2 && y2 < 400) {
        return Err("Invalid MDP preview source rectangle".into());
    }
    let (width, height) = (x2 - x1 + 1, y2 - y1 + 1);
    if dx + width > 240 || dy + height > 400 {
        return Err("MDP preview destination exceeds the panel".into());
    }
    let mut rows = Vec::with_capacity(height as usize);
    for y in 0..height {
        rows.push(mem.read_virt(source + ((y1 + y) * stride + x1) * 2, width as usize * 2).map_err(|u| u.0)?);
    }
    let mut s = shared.lock().unwrap();
    for (y, row) in rows.iter().enumerate() {
        for x in 0..width as usize {
            let v = u16::from_le_bytes([row[2 * x], row[2 * x + 1]]) as u32;
            let (r, g, b) = ((v >> 11) * 255 / 31, ((v >> 5) & 63) * 255 / 63, (v & 31) * 255 / 31);
            s.frame[(dy as usize + y) * PANEL.0 + dx as usize + x] = r << 16 | g << 8 | b;
        }
    }
    s.frames += 1;
    s.dirty = true;
    Ok(())
}

pub fn read_calibration(e: &Engine) -> Option<[i64; 7]> {
    let raw = Mem(e).read_virt(CALIBRATION, 56).ok()?;
    let c: Vec<i64> = (0..7).map(|i| i64::from_le_bytes(raw[8 * i..8 * i + 8].try_into().unwrap())).collect();
    let (d, a, b, e_, f) = (c[0], c[1], c[2], c[4], c[5]);
    if d <= 0 || a as i128 * f as i128 - b as i128 * e_ as i128 == 0 {
        return None;
    }
    Some(c.try_into().unwrap())
}

fn round_half_even(v: f64) -> f64 {
    let r = v.round();
    if (v - v.trunc()).abs() == 0.5 && r % 2.0 != 0.0 { r - v.signum() } else { r }
}

/// touch_input.screen_to_raw: raw (rx, ry) whose calibrated position is panel pixel (x, y).
pub fn screen_to_raw(c: &[i64; 7], x: i32, y: i32) -> (u32, u32) {
    let [d, a, b, cc, e, f, g] = c.map(|v| v as i128);
    let (u, v) = (x as i128 * d - cc, y as i128 * d - g);
    let det = a * f - b * e;
    let rx = (u * f - b * v) as f64 / det as f64;
    let ry = (a * v - u * e) as f64 / det as f64;
    let clamp = |value: f64| round_half_even(value).clamp(0.0, RAW_MAX as f64) as u32;
    (clamp(rx), clamp(ry))
}

pub fn apply_input(m: &mut Machine, input: Input) {
    let now = m.now;
    match input {
        Input::Tap((rx, ry), end) => {
            let length = hold(match &end {
                End::None => TAP_MS,
                End::Point(..) => SWIPE_MS,
                End::Path(_) => GESTURE_MS,
            });
            m.touch.x = rx;
            m.touch.y = ry;
            m.touch.release = now + 1 + length;
            m.touch.path = match end {
                End::None => Vec::new(),
                End::Point(x2, y2) => vec![(rx, ry), (x2, y2)],
                End::Path(p) => std::iter::once((rx, ry)).chain(p).collect(),
            };
            m.touch.at = now + 1;
        }
        Input::Key(code) => {
            m.key.key = code;
            m.key.release = now + 1 + hold(KEY_MS);
            m.key.at = now + 1;
        }
        Input::Power => {
            m.power.release = now + 1 + hold(KEY_MS);
            m.power.at = now + 1;
        }
        Input::Cover => {
            m.cover.level ^= 1;
            m.cover.at = now + 1;
        }
        Input::TouchDown((rx, ry)) => {
            m.touch.x = rx;
            m.touch.y = ry;
            m.touch.path = Vec::new();
            m.touch.at = now + 1;
            m.touch.release = NEVER;
        }
        Input::TouchMove((rx, ry)) => {
            m.touch.x = rx;
            m.touch.y = ry;
        }
        Input::TouchUp => m.touch.release = (now + 1).max(m.touch.at + hold(TAP_MS)),
        Input::KeyDown(code) => {
            m.key.key = code;
            m.key.at = now + 1;
            m.key.release = NEVER;
        }
        Input::KeyUp => m.key.release = (now + 1).max(m.key.at + hold(KEY_MS)),
        Input::PowerDown => {
            m.power.at = now + 1;
            m.power.release = NEVER;
        }
        Input::PowerUp => m.power.release = (now + 1).max(m.power.at + hold(KEY_MS)),
        Input::Save | Input::Load | Input::Sim | Input::MemoryCard | Input::Firmware(_) => {}
    }
}

/// Write the machine and the shown frame to a snapshot file.
pub fn save_snapshot_file(m: &Machine, shared: &Mutex<Shared>, path: &std::path::Path) -> Result<String, String> {
    let extra: Vec<u8> = shared.lock().unwrap().frame.iter().flat_map(|p| p.to_le_bytes()).collect();
    let data = m.save_snapshot(&extra)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, &data).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(format!("Снимок сохранён: {} ({} МБ, {} инструкций)", short(path), data.len() >> 20, group(m.now)))
}

/// Apply a snapshot file to the machine and show its frame.
pub fn load_snapshot_file(m: &mut Machine, shared: &Mutex<Shared>, path: &std::path::Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let extra = m.load_snapshot(&data)?;
    let mut s = shared.lock().unwrap();
    if extra.len() == s.frame.len() * 4 {
        for (p, b) in s.frame.iter_mut().zip(extra.chunks_exact(4)) {
            *p = u32::from_le_bytes(b.try_into().unwrap());
        }
    }
    s.now = m.now;
    s.dirty = true;
    Ok(format!("Снимок загружен: {} ({} инструкций)", short(path), group(m.now)))
}

/// Emulator thread: build the machine, then run in ticks, exchanging state with the window.
/// Loading a snapshot builds a fresh machine and applies the file to it.
pub fn emulator_thread(shared: Arc<Mutex<Shared>>, build: impl Fn(Option<&std::path::Path>) -> Result<Box<Machine>, String>, realtime: bool,
                       snapshot: std::path::PathBuf, load: bool) {
    // Firmware picked in the window (None: the command line's or the reference image).
    let firmware: RefCell<Option<std::path::PathBuf>> = RefCell::new(None);
    let fresh = || -> Result<Box<Machine>, String> {
        let mut m = build(firmware.borrow().as_deref())?;
        shared.lock().unwrap().firmware_note = m.firmware_note.clone();
        let watch_shared = shared.clone();
        m.on_watch = Some(Box::new(move |e: &Engine, _now| {
            if let Err(why) = capture_frame(e, &watch_shared) {
                let mut s = watch_shared.lock().unwrap();
                s.frame_errors += 1;
                // The first few failures go to stderr with the MDPIMG words, to see what the window lacks.
                if s.frame_errors <= 3 {
                    let words = Mem(e).read_virt(e.reg(uc::REG_R0), 48).map(|raw| {
                        raw.chunks(4).map(|c| format!("{:#x}", u32::from_le_bytes(c.try_into().unwrap()))).collect::<Vec<_>>().join(" ")
                    }).unwrap_or_default();
                    eprintln!("frame error: {why}; MDPIMG {words}");
                }
            }
        }));
        Ok(m)
    };
    let from_snapshot = || -> Result<(Box<Machine>, String), String> {
        let mut m = fresh()?;
        let text = load_snapshot_file(&mut m, &shared, &snapshot)?;
        Ok((m, text))
    };
    let note = |text: String| shared.lock().unwrap().note = Some(text);
    let failed = |e: String| format!("Снимок: ошибка: {e}");
    let mut machine = match fresh() {
        Ok(m) => m,
        Err(error) => {
            shared.lock().unwrap().stop = Some(format!("ошибка запуска: {error}"));
            return;
        }
    };
    if load {
        match from_snapshot() {
            Ok((m, text)) => {
                machine = m;
                note(text);
            }
            Err(e) => note(failed(e)),
        }
    }
    let rate = (COUNTER_SCALE * 32768) as f64;
    let mut origin = (Instant::now(), machine.now);
    loop {
        let target = machine.now + TICK;
        let going = unsafe { Machine::run_until(&mut *machine, target) };
        let calibration = read_calibration(&machine.e);
        let hold = Mem(&machine.e).read_virt(crate::machine::TOUCH_HOLD_STATE, 1).map(|b| b[0] == 1).unwrap_or(false);
        let inputs = {
            let mut s = shared.lock().unwrap();
            if s.guest_assert != machine.guest_assert {
                s.guest_assert = machine.guest_assert.clone();
                s.dirty = true;
            }
            if s.display_on != machine.display_on || s.touch_hold != hold {
                s.display_on = machine.display_on;
                s.touch_hold = hold;
                s.dirty = true;
            }
            if s.sim != machine.sim_inserted() || s.memory_card != machine.memory_card_inserted() {
                s.sim = machine.sim_inserted();
                s.memory_card = machine.memory_card_inserted();
                s.dirty = true;
            }
            s.now = machine.now;
            s.guest_seconds = machine.now as f64 / rate;
            s.leds = machine.led.colours();
            if calibration.is_some() {
                s.calibration = calibration;
            }
            if !going {
                s.stop = Some(format!("{} {}", machine.stop, machine.stop_detail.clone().unwrap_or_default()));
                // The window line is cut at its edge: the full reason goes to stderr too.
                eprintln!("stop at {}: {}", machine.now, s.stop.as_deref().unwrap_or_default());
                s.dirty = true;
            }
            if !going || s.quit {
                break;
            }
            std::mem::take(&mut s.inputs)
        };
        for input in inputs {
            match input {
                Input::Save => note(save_snapshot_file(&machine, &shared, &snapshot).unwrap_or_else(failed)),
                Input::Firmware(path) => {
                    let previous = firmware.replace(Some(path));
                    let (sim, card) = (machine.sim_inserted(), machine.memory_card_inserted());
                    match fresh() {
                        Ok(mut m) => {
                            m.set_sim(sim);
                            m.set_memory_card(card);
                            machine = m;
                            origin = (Instant::now(), machine.now);
                            note("Прошивка сменена, телефон включается заново".into());
                        }
                        Err(e) => {
                            firmware.replace(previous);
                            note(format!("Прошивка: ошибка: {e}"));
                        }
                    }
                }
                Input::Sim | Input::MemoryCard => {
                    // Both slots sit under the battery: power off, flip one, power on; the
                    // other slot keeps its state.
                    let (mut sim, mut card) = (machine.sim_inserted(), machine.memory_card_inserted());
                    let text = if matches!(input, Input::Sim) {
                        sim = !sim;
                        if sim { "SIM вставлена" } else { "SIM вынута" }
                    } else {
                        card = !card;
                        if card { "Карта памяти вставлена" } else { "Карта памяти вынута" }
                    };
                    match fresh() {
                        Ok(mut m) => {
                            m.set_sim(sim);
                            m.set_memory_card(card);
                            machine = m;
                            origin = (Instant::now(), machine.now);
                            note(format!("{text}, телефон включается заново"));
                        }
                        Err(e) => note(format!("Перезапуск: ошибка: {e}")),
                    }
                }
                Input::Load => match from_snapshot() {
                    Ok((m, text)) => {
                        machine = m;
                        origin = (Instant::now(), machine.now);
                        note(text);
                    }
                    Err(e) => note(failed(e)),
                },
                input => {
                    if let Input::Tap(raw, _) = &input {
                        shared.lock().unwrap().last_tap = Some((machine.now, raw.0, raw.1));
                    }
                    apply_input(&mut machine, input);
                }
            }
        }
        if realtime {
            let ahead = (machine.now - origin.1) as f64 / rate - origin.0.elapsed().as_secs_f64();
            if ahead > 0.01 {
                std::thread::sleep(Duration::from_secs_f64(ahead.min(0.1)));
            }
        }
    }
}

// ---------------------------------------------------------------- Win32

type Hwnd = isize;
type Hdc = isize;
#[repr(C)]
struct WndClassW {
    style: u32,
    proc_: extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: isize,
    icon: isize,
    cursor: isize,
    background: isize,
    menu: *const u16,
    class: *const u16,
}
#[repr(C)]
#[derive(Default)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}
#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    erase: i32,
    rc: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}
#[repr(C)]
struct BitmapInfo {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    xppm: i32,
    yppm: i32,
    clr_used: u32,
    clr_important: u32,
    colors: [u32; 1],
}

#[repr(C)]
struct OpenFileNameW {
    struct_size: u32,
    owner: Hwnd,
    instance: isize,
    filter: *const u16,
    custom_filter: *mut u16,
    max_custom_filter: u32,
    filter_index: u32,
    file: *mut u16,
    max_file: u32,
    file_title: *mut u16,
    max_file_title: u32,
    initial_dir: *const u16,
    title: *const u16,
    flags: u32,
    file_offset: u16,
    file_extension: u16,
    default_ext: *const u16,
    cust_data: isize,
    hook: usize,
    template_name: *const u16,
    reserved_ptr: usize,
    reserved: u32,
    flags_ex: u32,
}
#[link(name = "comdlg32", kind = "raw-dylib")]
extern "system" {
    fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    fn CommDlgExtendedError() -> u32;
}

/// File dialog for a firmware PDL; None when cancelled.
fn open_firmware_dialog(owner: Hwnd) -> Result<Option<std::path::PathBuf>, String> {
    use std::os::windows::ffi::OsStringExt;
    let filter: Vec<u16> = "Прошивка PDL (*.pdl)\0*.pdl\0Все файлы\0*.*\0\0".encode_utf16().collect();
    let title = wide("Прошивка для эмулятора (телефон включится заново)");
    let mut file = vec![0u16; 1024];
    let mut ofn = OpenFileNameW {
        struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        owner,
        instance: 0,
        filter: filter.as_ptr(),
        custom_filter: std::ptr::null_mut(),
        max_custom_filter: 0,
        filter_index: 1,
        file: file.as_mut_ptr(),
        max_file: file.len() as u32,
        file_title: std::ptr::null_mut(),
        max_file_title: 0,
        initial_dir: std::ptr::null(),
        title: title.as_ptr(),
        flags: 0x0000_1000 | 0x0000_0800 | 0x0000_0008, // OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
        file_offset: 0,
        file_extension: 0,
        default_ext: std::ptr::null(),
        cust_data: 0,
        hook: 0,
        template_name: std::ptr::null(),
        reserved_ptr: 0,
        reserved: 0,
        flags_ex: 0,
    };
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        let error = unsafe { CommDlgExtendedError() };
        return if error == 0 { Ok(None) } else { Err(format!("Диалог прошивки: ошибка Windows {error:#x}")) };
    }
    let len = file.iter().position(|c| *c == 0).unwrap_or(file.len());
    Ok(Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(&file[..len]))))
}

#[link(name = "user32", kind = "raw-dylib")]
extern "system" {
    fn RegisterClassW(c: *const WndClassW) -> u16;
    fn CreateWindowExW(ex: u32, class: *const u16, title: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, inst: isize, param: *mut c_void) -> Hwnd;
    fn DefWindowProcW(h: Hwnd, m: u32, w: usize, l: isize) -> isize;
    fn GetMessageW(m: *mut Msg, h: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(m: *const Msg) -> i32;
    fn DispatchMessageW(m: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn InvalidateRect(h: Hwnd, r: *const Rect, erase: i32) -> i32;
    fn BeginPaint(h: Hwnd, p: *mut PaintStruct) -> Hdc;
    fn EndPaint(h: Hwnd, p: *const PaintStruct) -> i32;
    fn SetTimer(h: Hwnd, id: usize, ms: u32, f: usize) -> usize;
    fn LoadCursorW(inst: isize, name: usize) -> isize;
    fn SetCapture(h: Hwnd) -> isize;
    fn ReleaseCapture() -> i32;
    fn AdjustWindowRect(r: *mut Rect, style: u32, menu: i32) -> i32;
    fn FillRect(dc: Hdc, r: *const Rect, brush: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
}
#[link(name = "gdi32", kind = "raw-dylib")]
extern "system" {
    fn StretchDIBits(dc: Hdc, xd: i32, yd: i32, wd: i32, hd: i32, xs: i32, ys: i32, ws: i32, hs: i32, bits: *const c_void, info: *const BitmapInfo, usage: u32, rop: u32) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn DeleteObject(o: isize) -> i32;
    fn SelectObject(dc: Hdc, o: isize) -> isize;
    fn Ellipse(dc: Hdc, l: i32, t: i32, r: i32, b: i32) -> i32;
    fn SetBkMode(dc: Hdc, mode: i32) -> i32;
    fn SetTextColor(dc: Hdc, color: u32) -> u32;
    fn TextOutW(dc: Hdc, x: i32, y: i32, s: *const u16, n: i32) -> i32;
    fn CreateCompatibleDC(dc: Hdc) -> Hdc;
    fn CreateCompatibleBitmap(dc: Hdc, w: i32, h: i32) -> isize;
    fn BitBlt(dc: Hdc, x: i32, y: i32, w: i32, h: i32, src: Hdc, sx: i32, sy: i32, rop: u32) -> i32;
    fn DeleteDC(dc: Hdc) -> i32;
    fn GetStockObject(i: i32) -> isize;
    fn CreatePen(style: i32, width: i32, color: u32) -> isize;
    fn RoundRect(dc: Hdc, l: i32, t: i32, r: i32, b: i32, w: i32, h: i32) -> i32;
    fn GetTextExtentPoint32W(dc: Hdc, s: *const u16, n: i32, size: *mut [i32; 2]) -> i32;
}
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
/// COLORREF from 0xRRGGBB.
fn colorref(rgb: u32) -> u32 {
    (rgb >> 16 & 0xFF) | (rgb & 0xFF00) | (rgb & 0xFF) << 16
}

const BUTTONS: [&str; 10] = ["1  камера (0x1E)", "2  громк+ (0x1C)", "3  громк− (0x1D)", "4  End / питание", "5  шторка камеры (сзади)",
                            "6  SIM", "7  карта памяти", "F5  сохранить снимок", "F9  загрузить снимок", "Прошивка… (перезапуск)"];
/// Side keys on the body (front view). Fractions of the body height from the user manual (p. 17)
/// and the side photos 05.jpg / 06.jpg; `button` is the BUTTONS index (keyboard digit - 1).
struct SideKey {
    left: bool,
    from: f64,
    to: f64,
    button: usize,
    caption: &'static str,
}
const SIDE_KEYS: [SideKey; 4] = [
    SideKey { left: true, from: 0.245, to: 0.305, button: 1, caption: "2  퀵설정 / громк+" },
    SideKey { left: true, from: 0.310, to: 0.370, button: 2, caption: "3  상황별 모드 / громк−" },
    SideKey { left: false, from: 0.460, to: 0.515, button: 3, caption: "4  종료 / End, питание" },
    SideKey { left: false, from: 0.865, to: 0.920, button: 0, caption: "1  Home / камера" },
];
/// Parts drawn without a function: I/O port cover (right), infrared port (left).
const SIDE_PARTS: [(bool, f64, f64, &str); 2] = [(false, 0.18, 0.30, "I/O"), (true, 0.53, 0.56, "ИК-порт")];
/// BUTTONS from this index are panel buttons; the first ones are the side keys.
const FIRST_PANEL_BUTTON: usize = 4;
/// Button caption; the SIM and memory card buttons show the slot state.
fn button_label(i: usize, sim: bool, memory_card: bool) -> String {
    let slot = |present: bool| if present { "есть → вынуть" } else { "нет → вставить" };
    match i {
        5 => format!("6  SIM: {} (перезапуск)", slot(sim)),
        6 => format!("7  Карта: {} (перезапуск)", slot(memory_card)),
        _ => BUTTONS[i].to_string(),
    }
}
fn button_input(i: usize) -> Input {
    match i {
        0 => Input::Key(0x1E),
        1 => Input::Key(0x1C),
        2 => Input::Key(0x1D),
        3 => Input::Power,
        4 => Input::Cover,
        5 => Input::Sim,
        6 => Input::MemoryCard,
        7 => Input::Save,
        8 => Input::Load,
        _ => Input::Firmware(std::path::PathBuf::new()), // the window opens the file dialog
    }
}

struct App {
    shared: Arc<Mutex<Shared>>,
    scale: f64,
    /// Screen touch held: last raw position sent.
    touching: Option<(u32, u32)>,
    /// Key or power button held (from a button or the keyboard), released on mouse/key up.
    held: Option<Input>,
    /// BUTTONS index of the held key, drawn pressed.
    held_button: Option<usize>,
    stroke: Option<Vec<(i32, i32)>>,
    message: String,
    firmware_dialog_requested: bool,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// A modal dialog pumps window messages. Drop the App borrow before entering
/// it, so paint/timer/close messages can still access the application state.
fn dispatch_firmware_dialog(select: impl FnOnce() -> Result<Option<std::path::PathBuf>, String>) {
    let requested = APP.with(|app| {
        let Ok(mut app) = app.try_borrow_mut() else { return false };
        app.as_mut().is_some_and(|app| std::mem::take(&mut app.firmware_dialog_requested))
    });
    if !requested {
        return;
    }
    let selected = select();
    APP.with(|app| {
        let mut app = app.borrow_mut();
        let Some(app) = app.as_mut() else { return };
        match selected {
            Ok(Some(path)) => app.queue(Input::Firmware(path)),
            Ok(None) => {},
            Err(error) => app.message = error,
        }
    });
}

impl App {
    fn screen_rect(&self) -> Rect {
        let (left, top) = (GUTTER + BEZEL_SIDE, 10 + BEZEL_TOP);
        Rect { left, top, right: left + (PANEL.0 as f64 * self.scale).round() as i32, bottom: top + (PANEL.1 as f64 * self.scale).round() as i32 }
    }
    fn body_rect(&self) -> Rect {
        let (s, p) = (self.screen_rect(), self.pad_rect());
        Rect { left: s.left - BEZEL_SIDE, top: s.top - BEZEL_TOP, right: s.right + BEZEL_SIDE, bottom: p.bottom + BEZEL_BOTTOM }
    }
    /// Window y for a fraction of the real body height. The drawn body has other proportions,
    /// so the real screen edges (REAL_SCREEN) map to the drawn screen edges, piecewise linear.
    fn body_y(&self, f: f64) -> i32 {
        let (b, s) = (self.body_rect(), self.screen_rect());
        let points = [(0.0, b.top), (REAL_SCREEN.0, s.top), (REAL_SCREEN.1, s.bottom), (1.0, b.bottom)];
        let i = points.windows(2).position(|w| f <= w[1].0).unwrap_or(2);
        let ((f0, y0), (f1, y1)) = (points[i], points[i + 1]);
        y0 + ((f - f0) / (f1 - f0) * (y1 - y0) as f64).round() as i32
    }
    /// A side part at fractions of the real body height; left or right side, 7 px proud.
    fn side_rect(&self, left: bool, from: f64, to: f64) -> Rect {
        let b = self.body_rect();
        let (top, bottom) = (self.body_y(from), self.body_y(to));
        if left { Rect { left: b.left - 7, top, right: b.left, bottom } } else { Rect { left: b.right, top, right: b.right + 7, bottom } }
    }
    /// Clickable area of a side key: the key and its caption in the gutter.
    fn side_hit(&self, key: &SideKey) -> Rect {
        let r = self.side_rect(key.left, key.from, key.to);
        if key.left { Rect { left: r.left - GUTTER + 12, ..r } } else { Rect { right: r.right + GUTTER - 12, ..r } }
    }
    fn pad_rect(&self) -> Rect {
        let s = self.screen_rect();
        Rect { left: s.left, top: s.bottom + 6, right: s.right, bottom: s.bottom + 6 + PAD_HEIGHT }
    }
    fn right_x(&self) -> i32 {
        self.body_rect().right + GUTTER
    }
    /// Panel buttons (not on the body): BUTTONS[FIRST_PANEL_BUTTON..].
    fn button_rect(&self, i: usize) -> Rect {
        let top = 200 + (i - FIRST_PANEL_BUTTON) as i32 * 36;
        Rect { left: self.right_x(), top, right: self.right_x() + 220, bottom: top + 28 }
    }
    fn client_size(&self) -> (i32, i32) {
        (self.right_x() + 380, self.body_rect().bottom + 10)
    }
    fn panel_point(&self, x: i32, y: i32) -> Option<(i32, i32)> {
        let s = self.screen_rect();
        let (px, py) = (((x - s.left) as f64 / self.scale) as i32, ((y - s.top) as f64 / self.scale) as i32);
        (x >= s.left && y >= s.top && px < PANEL.0 as i32 && py < PANEL.1 as i32).then_some((px, py))
    }
    /// Panel point for a drag that left the screen: clamped to the edge.
    fn clamped_panel_point(&self, x: i32, y: i32) -> (i32, i32) {
        let s = self.screen_rect();
        let px = ((x - s.left) as f64 / self.scale) as i32;
        let py = ((y - s.top) as f64 / self.scale) as i32;
        (px.clamp(0, PANEL.0 as i32 - 1), py.clamp(0, PANEL.1 as i32 - 1))
    }
    fn pad_point(&self, x: i32, y: i32) -> (i32, i32) {
        let p = self.pad_rect();
        let (w, h) = (p.right - p.left, p.bottom - p.top);
        let px = (x - p.left).clamp(0, w - 1) * PANEL.0 as i32 / w;
        let py = PAD_Y.0 + (y - p.top).clamp(0, h - 1) * (PAD_Y.1 - PAD_Y.0) / (h - 1);
        (px, py)
    }
    fn inside(r: &Rect, x: i32, y: i32) -> bool {
        x >= r.left && x < r.right && y >= r.top && y < r.bottom
    }
    fn queue(&mut self, input: Input) {
        self.shared.lock().unwrap().inputs.push(input);
    }
    fn calibration(&mut self) -> Option<[i64; 7]> {
        let c = self.shared.lock().unwrap().calibration;
        if c.is_none() {
            self.message = "Калибровка касания ещё не прочитана из памяти гостя".into();
        }
        c
    }

    /// Press for a button index: held keys go down now and up on release.
    fn press_button(&mut self, i: usize) {
        self.release_held();
        match button_input(i) {
            Input::Key(code) => {
                self.queue(Input::KeyDown(code));
                self.held = Some(Input::KeyUp);
                self.held_button = Some(i);
            }
            Input::Power => {
                self.queue(Input::PowerDown);
                self.held = Some(Input::PowerUp);
                self.held_button = Some(i);
            }
            Input::Firmware(_) => {
                self.firmware_dialog_requested = true;
            }
            other => self.queue(other),
        }
    }
    fn release_held(&mut self) {
        self.held_button = None;
        if let Some(up) = self.held.take() {
            self.queue(up);
        }
    }

    fn mouse_down(&mut self, x: i32, y: i32) {
        if let Some(p) = self.panel_point(x, y) {
            let Some(c) = self.calibration() else { return };
            let raw = screen_to_raw(&c, p.0, p.1);
            self.queue(Input::TouchDown(raw));
            self.touching = Some(raw);
        } else if Self::inside(&self.pad_rect(), x, y) {
            self.stroke = Some(vec![self.pad_point(x, y)]);
        } else if let Some(k) = SIDE_KEYS.iter().find(|k| Self::inside(&self.side_hit(k), x, y)) {
            self.press_button(k.button);
        } else if let Some(i) = (FIRST_PANEL_BUTTON..BUTTONS.len()).find(|i| Self::inside(&self.button_rect(*i), x, y)) {
            self.press_button(i);
        }
    }
    fn mouse_move(&mut self, x: i32, y: i32) {
        let p = self.pad_point(x, y);
        if let Some(stroke) = self.stroke.as_mut() {
            stroke.push(p);
        }
        if let Some(last) = self.touching {
            let Some(c) = self.shared.lock().unwrap().calibration else { return };
            let (px, py) = self.clamped_panel_point(x, y);
            let raw = screen_to_raw(&c, px, py);
            if raw != last {
                self.queue(Input::TouchMove(raw));
                self.touching = Some(raw);
            }
        }
    }
    fn mouse_up(&mut self, x: i32, y: i32) {
        if self.touching.take().is_some() {
            self.queue(Input::TouchUp);
        }
        self.release_held();
        if let Some(mut stroke) = self.stroke.take() {
            let Some(c) = self.calibration() else { return };
            stroke.push(self.pad_point(x, y));
            let (xs, ys): (Vec<i32>, Vec<i32>) = stroke.iter().copied().unzip();
            let raw: Vec<(u32, u32)> = stroke.iter().map(|p| screen_to_raw(&c, p.0, p.1)).collect();
            let spread = (xs.iter().max().unwrap() - xs.iter().min().unwrap()).max(ys.iter().max().unwrap() - ys.iter().min().unwrap());
            if spread < SWIPE_MIN_PIXELS {
                self.queue(Input::Tap(raw[0], End::None));
                return;
            }
            let step = (raw.len() / GESTURE_POINTS).max(1);
            let mut path: Vec<(u32, u32)> = raw.iter().step_by(step).copied().collect();
            if path.last() != raw.last() {
                path.push(*raw.last().unwrap());
            }
            let first = path.remove(0);
            self.queue(Input::Tap(first, End::Path(path)));
        }
    }

    fn paint(&self, dc: Hdc) {
        let (w, h) = self.client_size();
        unsafe {
            let mem = CreateCompatibleDC(dc);
            let bitmap = CreateCompatibleBitmap(dc, w, h);
            let old_bitmap = SelectObject(mem, bitmap);
            let bg = CreateSolidBrush(colorref(0x20_2028));
            FillRect(mem, &Rect { left: 0, top: 0, right: w, bottom: h }, bg);
            DeleteObject(bg);
            let s = self.shared.lock().unwrap();
            let info = BitmapInfo {
                size: 40,
                width: PANEL.0 as i32,
                height: -(PANEL.1 as i32),
                planes: 1,
                bit_count: 32,
                compression: 0,
                size_image: 0,
                xppm: 0,
                yppm: 0,
                clr_used: 0,
                clr_important: 0,
                colors: [0],
            };
            // Body (front view): outline, earpiece slot, front camera.
            let b = self.body_rect();
            let body_brush = CreateSolidBrush(colorref(0x14_1418));
            let body_pen = CreatePen(0, 2, colorref(0x8C_7458));
            let (old_b, old_p) = (SelectObject(mem, body_brush), SelectObject(mem, body_pen));
            RoundRect(mem, b.left, b.top, b.right, b.bottom, 36, 36);
            let cx = (b.left + b.right) / 2;
            RoundRect(mem, cx - 34, b.top + 18, cx + 34, b.top + 26, 8, 8);
            Ellipse(mem, b.left + 22, b.top + 14, b.left + 36, b.top + 28);
            SelectObject(mem, old_b);
            SelectObject(mem, old_p);
            DeleteObject(body_brush);
            DeleteObject(body_pen);
            let r = self.screen_rect();
            // LCD off (disp_off): show the last picture dimmed, as on the phone with the backlight out.
            let dimmed: Vec<u32>;
            let pixels = if s.display_on {
                &s.frame
            } else {
                dimmed = s.frame.iter().map(|p| (p >> 2) & 0x3F3F3F).collect();
                &dimmed
            };
            StretchDIBits(mem, r.left, r.top, r.right - r.left, r.bottom - r.top, 0, 0, PANEL.0 as i32, PANEL.1 as i32, pixels.as_ptr() as *const c_void, &info, 0, 0x00CC_0020);
            // Jewel-box pad with the dot LEDs (led_matrix.position, viewer.show_leds).
            let pad = self.pad_rect();
            let pad_brush = CreateSolidBrush(colorref(0x10_1014));
            FillRect(mem, &pad, pad_brush);
            DeleteObject(pad_brush);
            let pen = CreatePen(0, 1, colorref(0x33_3333));
            let old_pen = SelectObject(mem, pen);
            let width = (pad.right - pad.left) as f64;
            for led in 0..23usize {
                let (row, column) = if led < 20 { (led % 5, 2 * (led / 5) + (led % 5) % 2) } else { (2 * (led - 20), 8) };
                let x = pad.left as f64 + width / 2.0 + (column as f64 - 4.0) * 26.0 * 0.9;
                let y = pad.top as f64 + 4.0 + 13.0 + row as f64 * 26.0;
                let rgb = s.leds.get(led).copied().unwrap_or([0; 3]);
                let level = rgb.map(|v| if v == 0 { 0u32 } else { (255.0 * (v as f64 / 255.0).sqrt()).round().min(255.0) as u32 });
                let colour = if level.iter().all(|v| *v == 0) { 0x20_2028 } else { level[0] << 16 | level[1] << 8 | level[2] };
                let brush = CreateSolidBrush(colorref(colour));
                let old = SelectObject(mem, brush);
                Ellipse(mem, (x - 8.0) as i32, (y - 8.0) as i32, (x + 8.0) as i32, (y + 8.0) as i32);
                SelectObject(mem, old);
                DeleteObject(brush);
            }
            SelectObject(mem, old_pen);
            DeleteObject(pen);
            // Status and buttons.
            SelectObject(mem, GetStockObject(17)); // DEFAULT_GUI_FONT
            SetBkMode(mem, 1);
            SetTextColor(mem, colorref(0xE8_E8E8));
            // Side keys (pressed ones lighter) and side parts with captions in the gutters.
            let caption = |r: &Rect, left: bool, text: &str, colour: u32| {
                SetTextColor(mem, colorref(colour));
                let t: Vec<u16> = text.encode_utf16().collect();
                let y = (r.top + r.bottom) / 2 - 7;
                // Left captions end at the key, right ones start there.
                let mut size = [0i32; 2];
                GetTextExtentPoint32W(mem, t.as_ptr(), t.len() as i32, &mut size);
                let x = if left { (r.left - 8 - size[0]).max(4) } else { r.right + 8 };
                TextOutW(mem, x, y, t.as_ptr(), t.len() as i32);
            };
            for (left, from, to, text) in SIDE_PARTS {
                let r = self.side_rect(left, from, to);
                let part = CreateSolidBrush(colorref(0x50_4A44));
                FillRect(mem, &r, part);
                DeleteObject(part);
                caption(&r, left, text, 0x80_8080);
            }
            for k in &SIDE_KEYS {
                let r = self.side_rect(k.left, k.from, k.to);
                let pressed = self.held_button == Some(k.button);
                let key = CreateSolidBrush(colorref(if pressed { 0xF0_C890 } else { 0xB0_9070 }));
                FillRect(mem, &r, key);
                DeleteObject(key);
                caption(&r, k.left, k.caption, if pressed { 0xFF_E0A0 } else { 0xE8_E8E8 });
            }
            SetTextColor(mem, colorref(0xE8_E8E8));
            let elapsed = s.started.elapsed().as_secs_f64();
            let mut lines = vec![
                format!("Инструкций: {}", group(s.now)),
                format!("Гостевое время: {:.1} с, реальное: {:.0} с", s.guest_seconds, elapsed),
                format!("Кадров MDP: {} (ошибок {})", s.frames, s.frame_errors),
                "Экран и кнопки держатся, пока держишь мышь/клавишу;".to_string(),
                "протяжка по экрану = свайп.".to_string(),
                "на панели с LED (jewel-box) — жест.".to_string(),
            ];
            if !s.firmware_note.is_empty() {
                lines.push(s.firmware_note.clone());
            }
            if let Some((at, x, y)) = s.last_tap {
                lines.push(format!("Касание: raw X={x} Y={y} в {}", group(at)));
            }
            if let Some(stop) = &s.stop {
                lines.push(format!("Остановка: {stop}"));
            }
            if let Some(note) = &s.note {
                lines.push(note.clone());
            }
            if let Some(a) = &s.guest_assert {
                lines.push(format!("Прошивка: {a}"));
                lines.push("и ушла в сброс; F9 вернёт снимок.".to_string());
            }
            if !s.display_on {
                lines.push("Экран погашен прошивкой (таймаут подсветки).".to_string());
            }
            if s.touch_hold {
                lines.push("Касание заблокировано (Hold): нажмите 4 (End).".to_string());
            } else if !s.display_on {
                lines.push("Первое касание или клавиша будят экран.".to_string());
            }
            if !self.message.is_empty() {
                lines.push(self.message.clone());
            }
            for (i, line) in lines.iter().enumerate() {
                let t: Vec<u16> = line.encode_utf16().collect();
                TextOutW(mem, self.right_x(), 10 + i as i32 * 18, t.as_ptr(), t.len() as i32);
            }
            let (sim, memory_card) = (s.sim, s.memory_card);
            drop(s);
            let button_brush = CreateSolidBrush(colorref(0x33_3340));
            for i in FIRST_PANEL_BUTTON..BUTTONS.len() {
                let r = self.button_rect(i);
                FillRect(mem, &r, button_brush);
                let t: Vec<u16> = button_label(i, sim, memory_card).encode_utf16().collect();
                TextOutW(mem, r.left + 10, r.top + 7, t.as_ptr(), t.len() as i32);
            }
            DeleteObject(button_brush);
            BitBlt(dc, 0, 0, w, h, mem, 0, 0, 0x00CC_0020);
            SelectObject(mem, old_bitmap);
            DeleteObject(bitmap);
            DeleteDC(mem);
        }
    }
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

extern "system" fn wndproc(h: Hwnd, msg: u32, w: usize, l: isize) -> isize {
    let (x, y) = ((l & 0xFFFF) as i16 as i32, ((l >> 16) & 0xFFFF) as i16 as i32);
    // Win32 may re-enter the window procedure (SetCapture, PostQuitMessage, ...): never panic on a
    // busy RefCell, and make those calls outside the borrow.
    match msg {
        0x201 => unsafe {
            SetCapture(h);
        },
        0x202 => unsafe {
            ReleaseCapture();
        },
        _ => {}
    }
    let handled = APP.with(|app| {
        let Ok(mut app) = app.try_borrow_mut() else { return false };
        let Some(app) = app.as_mut() else { return false };
        match msg {
            0x0F => {
                let mut ps: PaintStruct = unsafe { std::mem::zeroed() };
                let dc = unsafe { BeginPaint(h, &mut ps) };
                app.paint(dc);
                unsafe { EndPaint(h, &ps) };
                true
            }
            0x14 => true, // WM_ERASEBKGND: painted with double buffering
            0x113 => {
                unsafe { InvalidateRect(h, std::ptr::null(), 0) };
                true
            }
            0x201 => {
                app.mouse_down(x, y);
                true
            }
            0x200 => {
                if w & 1 != 0 {
                    app.mouse_move(x, y);
                }
                true
            }
            0x202 => {
                app.mouse_up(x, y);
                true
            }
            0x101 => {
                if (0x31..=0x34).contains(&w) {
                    app.release_held();
                }
                true
            }
            0x100 => {
                let repeat = l & (1 << 30) != 0;
                if let Some(i) = (0x31..=0x37).position(|k| k == w) {
                    if !repeat {
                        app.press_button(i);
                    }
                } else if w == 0x74 {
                    app.queue(Input::Save); // VK_F5
                } else if w == 0x78 {
                    app.queue(Input::Load); // VK_F9
                }
                true
            }
            0x02 => {
                app.shared.lock().unwrap().quit = true;
                true
            }
            _ => false,
        }
    });
    dispatch_firmware_dialog(|| {
        // WM_LBUTTONDOWN captured the mouse; the file dialog needs normal input.
        unsafe { ReleaseCapture() };
        open_firmware_dialog(h)
    });
    if msg == 0x02 {
        unsafe { PostQuitMessage(0) };
    }
    if handled { 0 } else { unsafe { DefWindowProcW(h, msg, w, l) } }
}

/// Open the window and run the message loop; the emulator thread must already be running.
pub fn run_window(shared: Arc<Mutex<Shared>>, scale: Option<f64>) {
    // Fit the window into the work area: screen + LED pad + caption and borders.
    let available = unsafe { GetSystemMetrics(17) } - PAD_HEIGHT - BEZEL_TOP - BEZEL_BOTTOM - 40; // SM_CYFULLSCREEN: work area below the caption
    let scale = scale.unwrap_or_else(|| (available as f64 / PANEL.1 as f64).clamp(1.0, 2.0));
    let app = App { shared, scale, touching: None, held: None, held_button: None, stroke: None, message: String::new(), firmware_dialog_requested: false };
    let (cw, ch) = app.client_size();
    APP.with(|a| *a.borrow_mut() = Some(app));
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class = wide("SkyEmuWindow");
        let wc = WndClassW {
            style: 0,
            proc_: wndproc,
            cls_extra: 0,
            wnd_extra: 0,
            instance,
            icon: 0,
            cursor: LoadCursorW(0, 32512),
            background: 0,
            menu: std::ptr::null(),
            class: class.as_ptr(),
        };
        RegisterClassW(&wc);
        let style = 0x00CA_0000 | 0x1000_0000;
        let mut r = Rect { left: 0, top: 0, right: cw, bottom: ch };
        AdjustWindowRect(&mut r, style, 0);
        let title = wide("IM-U590S — эмулятор (Rust)");
        let h = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), style, 40, 0, r.right - r.left, r.bottom - r.top, 0, 0, instance, std::ptr::null_mut());
        SetTimer(h, 1, 50, 0);
        let mut msg = Msg::default();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn new_shared() -> Arc<Mutex<Shared>> {
    Arc::new(Mutex::new(Shared {
        frame: vec![BACKGROUND; PANEL.0 * PANEL.1],
        frames: 0,
        frame_errors: 0,
        leds: Vec::new(),
        now: 0,
        calibration: None,
        inputs: Vec::new(),
        last_tap: None,
        stop: None,
        quit: false,
        dirty: true,
        started: Instant::now(),
        guest_seconds: 0.0,
        note: None,
        display_on: true,
        touch_hold: false,
        guest_assert: None,
        sim: false,
        memory_card: false,
        firmware_note: String::new(),
    }))
}

/// Minimal PNG writer (stored deflate blocks) for frame dumps: 0x00RRGGBB pixels.
pub fn write_png(path: &std::path::Path, width: usize, height: usize, pixels: &[u32]) -> std::io::Result<()> {
    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
        }
        !c
    }
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            let p = pixels[y * width + x];
            raw.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, p as u8]);
        }
    }
    let mut z = vec![0x78, 0x01];
    for (i, chunk) in raw.chunks(65535).enumerate() {
        let last = (i + 1) * 65535 >= raw.len();
        z.push(last as u8);
        z.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        z.extend_from_slice(chunk);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &v in &raw {
        a = (a + v as u32) % 65521;
        b = (b + a) % 65521;
    }
    z.extend_from_slice(&(b << 16 | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    std::fs::write(path, out)
}

/// File name for status lines (the full path does not fit the column).
fn short(path: &std::path::Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string())
}

#[cfg(test)]
mod firmware_dialog_tests {
    use super::*;

    fn setup() -> Arc<Mutex<Shared>> {
        let shared = new_shared();
        APP.with(|app| *app.borrow_mut() = Some(App {
            shared: shared.clone(), scale: 1.0, touching: None, held: None,
            held_button: None, stroke: None, message: String::new(),
            firmware_dialog_requested: false,
        }));
        shared
    }

    #[test]
    fn picker_runs_outside_app_borrow_and_queues_unicode_path_once() {
        let shared = setup();
        let path = std::path::PathBuf::from("C:\\прошивки SKY\\사본(1)\\телефон.pdl");
        APP.with(|app| app.borrow_mut().as_mut().unwrap().press_button(8));
        assert!(shared.lock().unwrap().inputs.is_empty());
        dispatch_firmware_dialog(|| {
            APP.with(|app| assert!(app.try_borrow_mut().is_ok(), "modal messages must be able to access App"));
            // A nested timer/paint message must not reopen the same picker.
            dispatch_firmware_dialog(|| panic!("nested picker"));
            Ok(Some(path.clone()))
        });
        let mut state = shared.lock().unwrap();
        assert_eq!(state.inputs.len(), 1);
        assert!(matches!(state.inputs.pop(), Some(Input::Firmware(selected)) if selected == path));
    }

    #[test]
    fn cancel_preserves_frame_and_does_not_restart() {
        let shared = setup();
        shared.lock().unwrap().frame[0] = 0x123456;
        APP.with(|app| app.borrow_mut().as_mut().unwrap().press_button(8));
        dispatch_firmware_dialog(|| Ok(None));
        let state = shared.lock().unwrap();
        assert!(state.inputs.is_empty());
        assert_eq!(state.frame[0], 0x123456);
    }

    #[test]
    fn dialog_error_is_reported_instead_of_silent_cancel() {
        let shared = setup();
        APP.with(|app| app.borrow_mut().as_mut().unwrap().press_button(8));
        dispatch_firmware_dialog(|| Err("dialog failed 0x1".into()));
        assert!(shared.lock().unwrap().inputs.is_empty());
        APP.with(|app| assert_eq!(app.borrow().as_ref().unwrap().message, "dialog failed 0x1"));
    }

    #[test]
    fn native_openfilename_layout_matches_win64() {
        assert_eq!(std::mem::size_of::<OpenFileNameW>(), 152);
        assert_eq!(std::mem::offset_of!(OpenFileNameW, file), 48);
        assert_eq!(std::mem::offset_of!(OpenFileNameW, flags), 96);
        assert_eq!(std::mem::offset_of!(OpenFileNameW, hook), 120);
    }
}
