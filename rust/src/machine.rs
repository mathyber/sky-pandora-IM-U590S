//! The ui-fastpath machine of emulator/run.py probe() in fast mode: device windows with the
//! verified-site guards of attach_device, service() (halt skip, DSP handshakes, NV override,
//! device IRQs, inputs, timers), address checks, block/point hooks and the batch loop.
//!
//! Every step repeats the Python order exactly, so both write the same MMIO trace.
use crate::armv5;
use crate::dev::clock::{AuxClock, AuxReadFlags, Cgc, ClockGate, Dmov, DmovRead, DmovWrite, MemoryRefresh, Sdcc, LNA_DISCARDED_READS, STMR_EVENT_LINES};
use crate::dev::dsp::{I2cControl, Mdsp, Qdsp};
use crate::dev::extco::ExternalCo;
use crate::dev::i2c::LedMatrix;
use crate::dev::nandctl::NandController;
use crate::dev::pic::{pic_source_location, EarlyIrq, GpioInterrupt, IrqReadFlags, SecondaryGpio, SecondaryPic};
use crate::dev::sbi::SlowCounter;
use crate::dev::uim::Uim;
use crate::dev::uartdm::UartDm;
use crate::dev::usb::{UsbSecondary, UsbStartup};
use crate::dev::video::{Mddi, Mdp};
use crate::dev::{GuestMem, Unsupported, Windows, R};
use crate::firmware::Firmware;
use crate::nv::{self, NvOverride};
use crate::snap::{Reader, Snap};
use crate::uc::{self, Engine, MmioRead, MmioWrite, UcEngine};
use std::collections::{BTreeSet, HashMap};
use std::ffi::c_void;
use std::io::Write;

macro_rules! trace {
    ($m:expr, ($($t:tt)*)) => {
        if let Some(t) = $m.trace.as_mut() {
            let _ = t.write_fmt(format_args!($($t)*));
        }
    };
}

/// Fx-style hasher for the per-block instruction-count cache (SipHash is slow on the hot path).
#[derive(Default, Clone, Copy)]
pub struct BuildFx;
pub struct Fx(u64);
impl std::hash::BuildHasher for BuildFx {
    type Hasher = Fx;
    fn build_hasher(&self) -> Fx {
        Fx(0)
    }
}
impl std::hash::Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.write_u64(*b as u64);
        }
    }
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v as u64);
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x51_7cc1_b727_220a_95);
    }
}

pub const NEVER: u64 = 1 << 62;
/// disp_on / disp_off (analysis/symbols.txt): the firmware turns the LCD on and off (backlight timeout).
const DISP_ON: u32 = 0x0023_9330;
const DISP_OFF: u32 = 0x0023_9522;
/// assert_confirm_msg (analysis/symbols.txt): r0 is "ASSERT:file line[function]"; the firmware then resets.
const ASSERT_CONFIRM_MSG: u32 = 0x024D_01E4;
/// PAL_tmr_GetLocalTime after it read TIME_ZONE ([sp+4], hours) and USER_TIME_SET ([sp]):
/// local = clock + TIME_ZONE * 3600 unless the user set the time. Normally the network supplies
/// TIME_ZONE; there is none, so with the host clock the zone is +9 h, the same zone the
/// Flash home widget takes from MCC 450. The site's bytes are checked before each use.
const LOCAL_TIME_ZONE_SITE: u32 = 0x0185_9B42;
const LOCAL_TIME_ZONE_BYTES: [u8; 4] = [0x00, 0x98, 0x00, 0x28]; // ldr r0, [sp]; cmp r0, #0
const KOREA_TIME_ZONE: u32 = 9;
/// Second SDCC (HAL_sdcc_Init for the Wi-Fi SDIO slot writes 0xB800000C): same registers as
/// the first controller; no Atheros chip is modeled, so the slot answers like an empty one.
const SDCC2_BASE: u32 = 0xB800_0000;
/// rdm_issue_opens after rdm_reset_state_machine / rdm_remove_dup_mappings, before it walks the
/// device -> service map (byte per device, 0x0617EFAC; 0xFF = none). On a fresh EFS the map
/// from rdm_init has UART1 (device 1) -> DIAG (service 0) and USB CDC -> DATA. The firmware's
/// compatibility masks (rdm_set_bt_mode) allow the BT SoC service (3) only on UART1 and DIAG
/// also on USB DIAG (device 6). Hypothesis (--bluetooth): a phone set up at the factory keeps
/// UART1 -> BT SoC and USB DIAG -> DIAG in /RDM_DEV_MAP; rdm_notify then writes it to EFS.
const RDM_ISSUE_OPENS_SITE: u32 = 0x02E1_EAC2;
const RDM_ISSUE_OPENS_BYTES: [u8; 4] = [0xC0, 0x4C, 0xBD, 0x4F]; // ldr r4, [pc, #0x300]; ldr r7, [pc, #0x2f4]
const RDM_DEVICE_MAP: u32 = 0x0617_EFAC;
/// tsc_get_hold_state byte (UI_FASTPATH_RU.md): 1 while touch is locked (Hold) after the timeout.
pub const TOUCH_HOLD_STATE: u32 = 0x068E_A14D;
pub const FAST_BATCH: u64 = 10_000;
pub const FAST_SERVICE: u64 = 128;
pub const MDP_DISP_UPDATE: u32 = 0x0152_436C;

const TIMER_IRQ_SOURCE: u32 = 27;
const GSTMR_IRQ_SOURCE: u32 = 19;
const GPIO_GROUP1_VECTOR: u32 = 43;
const TOUCH_PEN_BIT: u32 = 0x400;
const TOUCH_GPIO_STATUS: u32 = 0x5E8;
const TOUCH_TRIGGER_EDGE: u32 = 0x5D4;
const TOUCH_TRIGGER_POLARITY: u32 = 0x5C0;
const MA_GPIO_STATUS: u32 = 0x5E0;
const MA_GPIO_BIT: u32 = 0x40;
const MA_GPIO_VECTOR: u32 = 42;
const PMIC_GPIO_STATUS: u32 = 0x5E4;
const PMIC_GPIO_BIT: u32 = 0x2;
const PMIC_TRIGGER_EDGE: u32 = 0x5D0;
const PMIC_TRIGGER_POLARITY: u32 = 0x5BC;
const COVER_GPIO_BIT: u32 = 0x4;
const KEY_ROW_IRQ_BITS: [(u32, u32); 2] = [(0x1, 0x80), (0x2, 0x100)];
pub fn key_matrix(code: u32) -> Option<(u32, u32)> {
    match code {
        0x1E => Some((0x1, 0x400)),
        0x1C => Some((0x1, 0x800)),
        0x1D => Some((0x2, 0x800)),
        _ => None,
    }
}
const STMR_EVENT_CHECK: u64 = 256;
const HALT_SKIP: u64 = 50_000_000;
const GSTMR_PERIOD: u64 = 619_552;
const IDLE_SKIP_PCS: [u32; 1] = [0x018B_61EE];
const FUNCTION_RETURNS: [(u32, u32); 5] = [(0x593664, 0), (0x885D88, 0), (0x1B4BD8A, 0), (0x220AFB4, 0), (0x18B5FF0, 0)];
const GUARDED_RETURN: (u32, u32, &str) = (0x7D49F16, 0, "f0b501252b1c5920000187b050a25449");
/// diagnostics=True point sites (USB_TRACE_SITES, MEMFILL_ENTRY, QDSP_READY_POLL, DIAGNOSTIC_SITES,
/// DISPLAY_SITES): read-only snapshots in Python, but their hooks also run service().
const DIAGNOSTIC_POINTS: [u32; 14] = [
    0x0212ACC6, 0x0212AF14, 0x0212AF36, 0x01B086FE, 0x018D34B0, 0x012340DC, 0x024D01E4, 0x02DE71BC,
    0x00239CBC, 0x0023A20E, 0x00239CD6, 0x00F3B5F2, 0x00F3B6E0, 0x027EC380,
];

/// Every PC the site guards compare (attach_device, usb.rs, dsp.rs, LNA reads). In turbo mode
/// an empty code hook sits on each, so Unicorn syncs PC/registers there for the MMIO callback.
const GUARD_SITES: [u32; 75] = [
    0xE82CC2, 0xE82CB8, 0xF00130D4, 0xF0013160, 0xE82722, 0xFC2176, 0x18105CC, 0x245F27E, 0x245F3EC,
    0x219D78, 0x2EE94D8, 0xFC240A, 0xFC1F2E, 0xFC2124, 0xFC2162, 0xFC23FE, 0x56DD56, 0x56DD68, 0xFC2120,
    0x2DE7578, 0x56C72A, 0x180F29A, 0x01E3C42C, 0x01E3C4D4, 0x14EAE32, 0x14EAE86, 0x1E4182A, 0x1E41950,
    0x14EAD7E, 0x14EAD84, 0x1E41B98, 0x0220E8B2, 0x0123A2C6, 0x0123A2D8, 0x2EE94D6, 0x56DD5A, 0x56DD6A,
    0x180F3F0, 0x01E3C91E, 0x01E3C92C, 0x180F2A0, 0x01E3C42E, 0x01E3C4D6, 0x1E41B94, 0x1E41B4E, 0x1E4179A,
    0x1E417AC, 0x1E41922, 0x1E4196C, 0x1E418BE, 0x1E41906, 0x01B086D6, 0x01B0870C, 0x01B0873A, 0x01B08760,
    0x01B08788, 0x01B0871E, 0x01B086B6, 0x01B086C6, 0x01B0873E, 0x01B08764, 0x01B0878E, 0x0183071E,
    0x01830724, 0xC030EA, 0x8E503E, 0xC0310C, 0x0212ACC6, 0x0212AF14, 0x0212AF36, 0x01B086FE, 0x018D34B0,
    0x012340DC, 0x024D01E4, 0x02DE71BC,
];

/// touch_press: a tap (path empty) or a drag along `path` (first point = (x, y)).
#[derive(Clone, Debug)]
pub struct TouchPress {
    pub at: u64,
    pub release: u64,
    pub x: u32,
    pub y: u32,
    pub z1: u32,
    pub z2: u32,
    pub path: Vec<(u32, u32)>,
}
#[derive(Clone, Debug)]
pub struct KeyPress {
    pub at: u64,
    pub release: u64,
    pub key: u32,
}
#[derive(Clone, Debug)]
pub struct PowerPress {
    pub at: u64,
    pub release: u64,
}
#[derive(Clone, Debug)]
pub struct CoverSwitch {
    pub at: u64,
    pub level: u32,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    Waiting,
    Down,
    Up,
}
#[derive(Clone, Debug)]
pub(crate) struct InputState {
    phase: Phase,
    released_at: u64,
    irq_entries: u64,
    level: Option<bool>,
    levels: [Option<bool>; 2],
}
impl InputState {
    fn new() -> Self {
        InputState { phase: Phase::Waiting, released_at: 0, irq_entries: 0, level: None, levels: [None; 2] }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Dev {
    Usb2,
    Usb,
    Sdcc,
    Sdcc2,
    Irq,
    Nand,
    Qdsp,
    Mdsp,
    Counter,
    SGpio,
    SPic,
    Aux,
    Gate,
    Refresh,
    Dmov,
    I2cCtl,
    Uim,
    UartDm,
    Co,
    Cgc(usize),
}

struct Cookie {
    machine: *mut Machine,
    dev: Dev,
    base: u32,
}

/// Guest memory for device models: physical Unicorn memory and page-table reads.
pub struct Mem<'a>(pub &'a Engine);
impl GuestMem for Mem<'_> {
    fn read_phys(&mut self, address: u32, n: usize) -> R<Vec<u8>> {
        let mut out = vec![0u8; n];
        self.0.mem_read(address as u64, &mut out).map_err(|e| Unsupported(format!("DMA read {address:#x}/{n:#x}: {e}")))?;
        Ok(out)
    }
    fn write_phys(&mut self, address: u32, data: &[u8]) -> R<()> {
        self.0.mem_write(address as u64, data).map_err(|e| Unsupported(format!("DMA write {address:#x}: {e}")))
    }
    fn translate(&mut self, virtual_address: u32) -> R<u32> {
        armv5::translate(self.0, virtual_address).map_err(Unsupported)
    }
    fn read_virt(&mut self, mut address: u32, mut n: usize) -> R<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        while n > 0 {
            let chunk = n.min(0x400 - (address & 0x3FF) as usize);
            let physical = self.translate(address)?;
            out.extend(self.read_phys(physical, chunk)?);
            address = address.wrapping_add(chunk as u32);
            n -= chunk;
        }
        Ok(out)
    }
}

pub struct Machine {
    pub e: Engine,
    pub now: u64,
    pub limit: u64,
    pub stop: String,
    pub stop_detail: Option<String>,
    resume: bool,
    begin: u32,
    // devices
    pub irq: EarlyIrq,
    usb: UsbStartup,
    usb2: UsbSecondary,
    sdcc: Sdcc,
    /// Second SD controller (Wi-Fi SDIO slot, docs/WIFI_RU.md): always an empty slot.
    sdcc2: Sdcc,
    nand: NandController,
    qdsp: Qdsp,
    mdsp: Mdsp,
    pub counter: SlowCounter,
    pub sgpio: SecondaryGpio,
    pub spic: SecondaryPic,
    aux: AuxClock,
    gate: ClockGate,
    refresh: MemoryRefresh,
    dmov: Dmov,
    i2c_control: I2cControl,
    uim: Uim,
    uartdm: UartDm,
    co: ExternalCo,
    cgc: Vec<Cgc>,
    win: Windows,
    pub led: LedMatrix,
    nv: Option<NvOverride>,
    cookies: Vec<Box<Cookie>>,
    // run state
    block_counts: HashMap<(u32, u32), u32, BuildFx>,
    service_due: u64,
    /// Turbo (not trace-equivalent): no Unicorn instruction count, the block hook ends a batch.
    pub turbo: bool,
    batch_end: u64,
    points: BTreeSet<u32>,
    /// Hook sites switched off for a modified firmware (disable_changed_sites).
    disabled: BTreeSet<u32>,
    /// Firmware file name and, for a modified image, what was switched off (window status).
    pub firmware_note: String,
    entries: BTreeSet<u32>,
    gstmr_next_at: u64,
    gstmr_requests: u64,
    stmr_cx8: Option<u64>,
    stmr_next_check: u64,
    // inputs (read live, like the Python dicts the viewer changes)
    pub touch: TouchPress,
    pub key: KeyPress,
    pub power: PowerPress,
    pub cover: CoverSwitch,
    touch_state: InputState,
    key_state: InputState,
    power_state: InputState,
    cover_state: InputState,
    // statistics
    pub irq_entries: u64,
    pub exceptions: [u64; 5],
    pub halt_skips: u64,
    pub halt_skipped: u64,
    pub watch_hits: u64,
    /// Called at MDP_DISP_UPDATE (watch_pcs) with the machine; the frontend grabs a frame.
    pub on_watch: Option<Box<dyn FnMut(&Engine, u64)>>,
    pub trace: Option<std::io::BufWriter<std::fs::File>>,
    pub trace_blocks: bool,
    /// Identifies the firmware image a snapshot was taken from.
    fw_tag: u64,
    /// Last disp_on / disp_off call: whether the firmware keeps the LCD on.
    pub display_on: bool,
    /// Bluetooth controller behind UART1DM (`--bluetooth`, docs/BLUETOOTH_RU.md).
    bluetooth: bool,
    /// Host file jobs on the internal file system (--efs-*; efs.rs). Not in snapshots.
    pub efs_jobs: std::collections::VecDeque<crate::efs::EfsJob>,
    efs_due: bool,
    /// A nested firmware call from the host is running: no device service, no batch end.
    guest_call: bool,
    /// SKYEMU_COVER: first execution of each block ("count address") appended to a file.
    pub coverage: Option<(std::collections::HashSet<u32>, std::fs::File)>,
    /// Text of the last firmware assertion (assert_confirm_msg), if any.
    pub guest_assert: Option<String>,
    /// Page hashes of guest RAM as built (before the first instruction): snapshots keep changed pages only.
    initial_pages: Vec<(u64, Vec<u64>)>,
}

fn masked(e: &Engine) -> bool {
    e.reg(uc::REG_CPSR) & 0x80 != 0
}

/// Secondary group latch for one pin (run.py gpio_trigger).
fn gpio_trigger(gi: &mut GpioInterrupt, bit: u32, level: bool, last: Option<bool>, status: u32, edge: u32, polarity: u32) {
    let high = gi.values.get(&polarity).copied().unwrap_or(0) & bit != 0;
    if gi.values.get(&edge).copied().unwrap_or(0) & bit != 0 {
        if let Some(l) = last {
            if level != l && level == high {
                gi.raise_pending(status, bit);
            }
        }
    } else if level == high && gi.pending_bits(status) & bit == 0 {
        gi.raise_pending(status, bit);
    }
}

fn round_half_even(v: f64) -> i64 {
    let r = v.round();
    if (v - v.trunc()).abs() == 0.5 && (r as i64) % 2 != 0 {
        (r - v.signum()) as i64
    } else {
        r as i64
    }
}

impl TouchPress {
    fn points(&self) -> Vec<(u32, u32)> {
        self.path.clone()
    }
    /// run.py drag_position: equal time per polyline segment.
    fn drag_position(&self, now: u64) -> (u32, u32) {
        let points = self.points();
        let span = (self.release - self.at) as f64;
        let elapsed = (now.saturating_sub(self.at) as f64).min(span);
        let t = elapsed / span * (points.len() - 1) as f64;
        let segment = (t as usize).min(points.len() - 2);
        let ((x0, y0), (x1, y1), f) = (points[segment], points[segment + 1], t - segment as f64);
        let x = round_half_even(x0 as f64 + (x1 as f64 - x0 as f64) * f);
        let y = round_half_even(y0 as f64 + (y1 as f64 - y0 as f64) * f);
        (x as u32, y as u32)
    }
}

impl Machine {
    pub fn new(e: Engine, fw: &Firmware, nand: NandController, nv: Option<NvOverride>, limit: u64) -> Box<Machine> {
        let entries: BTreeSet<u32> = fw.segments.iter().filter(|s| s.file_size > 0).map(|s| s.virtual_address).collect();
        let mut points: BTreeSet<u32> = FUNCTION_RETURNS.iter().map(|(a, _)| *a).collect();
        points.insert(GUARDED_RETURN.0);
        points.insert(MDP_DISP_UPDATE);
        points.insert(0xF000_816C);
        points.insert(0xF000_8060);
        points.extend(entries.iter().copied());
        points.extend(IDLE_SKIP_PCS);
        if nv.is_some() {
            points.insert(nv::READ_ITEM);
            points.insert(nv::WRITE_ITEM);
        }
        points.extend(DIAGNOSTIC_POINTS);
        let mut m = Box::new(Machine {
            e,
            now: 0,
            limit,
            stop: "instruction_budget".into(),
            stop_detail: None,
            resume: false,
            begin: fw.entry_physical,
            irq: EarlyIrq::new(),
            usb: UsbStartup::new(),
            usb2: UsbSecondary::new(),
            sdcc: Sdcc::new(),
            sdcc2: Sdcc::new(),
            nand,
            qdsp: Qdsp::new(),
            mdsp: Mdsp::new(),
            counter: SlowCounter::new(),
            sgpio: SecondaryGpio::new(),
            spic: SecondaryPic::new(),
            aux: AuxClock::new(),
            gate: ClockGate::new(),
            refresh: MemoryRefresh { value: None },
            dmov: Dmov::new(),
            i2c_control: I2cControl::new(),
            uim: Uim::new(),
            uartdm: UartDm::new(),
            co: ExternalCo::new(),
            cgc: Cgc::BASES.iter().map(|b| Cgc::new(*b)).collect(),
            win: Windows::new(),
            led: LedMatrix::default(),
            nv,
            cookies: Vec::new(),
            block_counts: HashMap::with_capacity_and_hasher(1 << 16, BuildFx),
            service_due: 0,
            turbo: false,
            batch_end: 0,
            points,
            disabled: BTreeSet::new(),
            firmware_note: String::new(),
            entries,
            gstmr_next_at: GSTMR_PERIOD,
            gstmr_requests: 0,
            stmr_cx8: None,
            stmr_next_check: 0,
            touch: TouchPress { at: NEVER, release: NEVER + 1, x: 0, y: 0, z1: 512, z2: 2048, path: Vec::new() },
            key: KeyPress { at: NEVER, release: NEVER + 1, key: 0x1E },
            power: PowerPress { at: NEVER, release: NEVER + 1 },
            cover: CoverSwitch { at: NEVER, level: 0 },
            touch_state: InputState::new(),
            key_state: InputState::new(),
            power_state: InputState::new(),
            cover_state: InputState::new(),
            irq_entries: 0,
            exceptions: [0; 5],
            halt_skips: 0,
            halt_skipped: 0,
            watch_hits: 0,
            on_watch: None,
            trace: None,
            trace_blocks: std::env::var_os("SKYEMU_TRACE_BLOCKS").is_some(),
            fw_tag: firmware_tag(fw),
            display_on: true,
            bluetooth: false,
            efs_jobs: std::collections::VecDeque::new(),
            efs_due: false,
            guest_call: false,
            coverage: None,
            guest_assert: None,
            initial_pages: Vec::new(),
        });
        // probe() setup order: ma_irq, touch, key, power, cover enable the pending models.
        m.irq.gpio_interrupt.enable_pending();
        m.spic.gpio_interrupt.enable_pending();
        m.counter.ssbi.pmic.pwr_model = true;
        m
    }

    /// Map the device windows in run.py order; Unicorn calls back into this machine.
    pub fn attach(self: &mut Box<Self>) -> Result<(), String> {
        let mut devices = vec![
            (Dev::Usb2, UsbSecondary::BASE),
            (Dev::Usb, UsbStartup::BASE),
            (Dev::Sdcc, Sdcc::BASE),
            (Dev::Sdcc2, SDCC2_BASE),
            (Dev::Irq, EarlyIrq::BASE),
            (Dev::Nand, NandController::BASE),
            (Dev::Qdsp, Qdsp::BASE),
            (Dev::Mdsp, Mdsp::BASE),
            (Dev::Counter, SlowCounter::BASE),
            (Dev::SGpio, SecondaryGpio::BASE),
            (Dev::SPic, SecondaryPic::BASE),
            (Dev::Aux, AuxClock::BASE),
            (Dev::Gate, ClockGate::BASE),
            (Dev::Refresh, MemoryRefresh::BASE),
            (Dev::Dmov, Dmov::BASE),
            (Dev::I2cCtl, I2cControl::BASE),
            (Dev::Uim, Uim::BASE),
            (Dev::UartDm, UartDm::BASE),
            (Dev::Co, ExternalCo::BASE),
        ];
        for (i, base) in Cgc::BASES.iter().enumerate() {
            devices.push((Dev::Cgc(i), *base));
        }
        let me: *mut Machine = &mut **self;
        for (dev, base) in devices {
            let mut cookie = Box::new(Cookie { machine: me, dev, base });
            let user = &mut *cookie as *mut Cookie as *mut c_void;
            unsafe {
                self.e.mmio_map(base as u64, 0x1000, io_read as MmioRead, io_write as MmioWrite, user).map_err(|e| format!("mmio {base:#x}: {e}"))?;
            }
            self.cookies.push(cookie);
        }
        unsafe {
            self.e.hook_raw(uc::UC_HOOK_BLOCK, on_block as *mut c_void, me as *mut c_void, 1, 0).map_err(|e| e.to_string())?;
            for site in self.points.clone() {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_point as *mut c_void, me as *mut c_void, site as u64, site as u64).map_err(|e| e.to_string())?;
            }
            if self.turbo {
                for site in GUARD_SITES.iter().filter(|s| !self.points.contains(s) && !self.disabled.contains(s)) {
                    self.e.hook_raw(uc::UC_HOOK_CODE, on_sync as *mut c_void, me as *mut c_void, *site as u64, *site as u64).map_err(|e| e.to_string())?;
                }
            }
            // Flag-only hooks: no service() call, so the exact trace is unchanged.
            for site in [DISP_ON, DISP_OFF].into_iter().filter(|s| !self.disabled.contains(s)) {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_display as *mut c_void, me as *mut c_void, site as u64, site as u64).map_err(|e| e.to_string())?;
            }
            if self.counter.ssbi.pmic.rtc_offset.is_some() && !self.disabled.contains(&LOCAL_TIME_ZONE_SITE) {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_local_time_zone as *mut c_void, me as *mut c_void, LOCAL_TIME_ZONE_SITE as u64, LOCAL_TIME_ZONE_SITE as u64).map_err(|e| e.to_string())?;
            }
            if self.bluetooth && !self.disabled.contains(&RDM_ISSUE_OPENS_SITE) {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_rdm_issue_opens as *mut c_void, me as *mut c_void, RDM_ISSUE_OPENS_SITE as u64, RDM_ISSUE_OPENS_SITE as u64).map_err(|e| e.to_string())?;
            }
            if !self.efs_jobs.is_empty() && !self.disabled.contains(&crate::efs::EFS_OPEN) {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_efs_open as *mut c_void, me as *mut c_void, crate::efs::EFS_OPEN as u64, crate::efs::EFS_OPEN as u64).map_err(|e| e.to_string())?;
            }
            if !self.disabled.contains(&ASSERT_CONFIRM_MSG) {
                self.e.hook_raw(uc::UC_HOOK_CODE, on_assert as *mut c_void, me as *mut c_void, ASSERT_CONFIRM_MSG as u64, ASSERT_CONFIRM_MSG as u64).map_err(|e| e.to_string())?;
            }
            self.e.hook_raw(uc::UC_HOOK_MEM_INVALID, on_invalid as *mut c_void, me as *mut c_void, 1, 0).map_err(|e| e.to_string())?;
            self.e.hook_raw(uc::UC_HOOK_INTR, on_interrupt as *mut c_void, me as *mut c_void, 1, 0).map_err(|e| e.to_string())?;
        }
        self.initial_pages = self.page_hashes()?;
        Ok(())
    }

    fn fail(&mut self, kind: &str, detail: String) {
        self.stop = kind.into();
        self.stop_detail = Some(detail);
        self.e.stop();
    }


    // ------------------------------------------------------------------ MMIO dispatch

    fn read_device(&mut self, dev: Dev, off: u32, size: u32, pc: u32) -> R<u32> {
        let lr = self.e.reg(uc::REG_LR);
        let now = self.now;
        match dev {
            Dev::Usb => {
                if !self.usb.read_allowed(off, pc) {
                    crate::bail!("Unsupported USB read register/site pair");
                }
                if (off, size, pc) == (0x184, 4, 0x01B0_871E) {
                    let r2 = self.e.reg(uc::REG_R0 + 2);
                    return self.usb.read_portsc_masked(r2);
                }
                self.usb.read(off, size)
            }
            Dev::Usb2 => self.usb2.read(off, size, pc),
            Dev::Sdcc => self.sdcc.read(off, size),
            Dev::Sdcc2 => self.sdcc2.read(off, size),
            Dev::Irq => {
                // Second-level status of group 0x448 (HAL table: status 0x48C, clear 0x418,
                // vector 31); only the UIM probe card drives it (bit 1).
                // UART1DM (Bluetooth HCI port) drives bit 0 of the same group.
                if (self.uim.card || self.bluetooth) && (off, size) == (0x48C, 4) {
                    let uim = if self.uim.irq_pending() { Uim::GROUP_BIT } else { 0 };
                    let uart = if self.uartdm.irq_pending() { UartDm::GROUP_BIT } else { 0 };
                    return Ok(uim | uart);
                }
                // Group 0x44C: the memory card controller (bit 0), only with a card.
                if self.sdcc.card.is_some() && (off, size) == (Sdcc::GROUP_STATUS, 4) {
                    return Ok(if self.sdcc.irq_pending() { Sdcc::GROUP_BIT } else { 0 });
                }
                if off == 0x4A4 || off == 0x4A8 {
                    let (site, caller) = if off == 0x4A4 { (0xE82CC2, 0x2E58AF5) } else { (0xE82CB8, 0x2E58AE9) };
                    let extra = off == 0x4A8 && lr == 0x5D084B;
                    if pc != site || (lr != caller && !extra) {
                        crate::bail!("PIC word outside verified trace or empty-stack check");
                    }
                }
                if (off == 0x49C && pc != 0xF001_30D4) || (off == 0x4A0 && pc != 0xF001_3160 && pc != 0xE82722) {
                    crate::bail!("PIC source/next-vector read outside verified sites");
                }
                if off == 0x494 && pc != 0xFC2176 {
                    crate::bail!("SBI completion status read outside verified poll site");
                }
                if off == 0xA00 && pc != 0x18105CC {
                    crate::bail!("Clock status 0x80000A00 read outside verified bit-0 test site");
                }
                if off == 0xA68 {
                    return self.usb.read_phy_control(off, size, pc);
                }
                let flags = IrqReadFlags {
                    discarded_adie: off == 0xA34 && (pc == 0x245F27E || pc == 0x245F3EC),
                    flash_type_read: off == 0x274 && pc == 0x219D78,
                    empty_pic_stack: off == 0x4A8 && lr == 0x5D084B,
                };
                self.irq.read(off, size, flags, &mut self.counter.ssbi)
            }
            Dev::Nand => self.nand.read(off, size),
            Dev::Qdsp => self.qdsp.read(off, size),
            Dev::Mdsp => self.mdsp.read(off, size),
            Dev::Counter => {
                if off == 0x4C0 && pc != 0x2EE94D8 {
                    crate::bail!("Timer status read outside verified post-write site");
                }
                if off & 0xFF == 0x10 && off < 0x300 && pc != 0xFC240A {
                    crate::bail!("SBI read data outside verified site");
                }
                self.counter.read(off, size, now, pc == 0xFC1F2E, pc == 0xFC2124)
            }
            Dev::SGpio => self.sgpio.read(off, size),
            Dev::SPic => self.spic.read(off, size, &self.sgpio.latches),
            Dev::Aux => {
                if off == 0x614 && pc != 0xFC2162 {
                    crate::bail!("Aux SBI done status read outside verified poll site");
                }
                if (0x580..0x600).contains(&off) && (off - 0x580) % 0x28 == 0x1C && pc != 0xFC23FE {
                    crate::bail!("Aux SBI read data outside verified site");
                }
                let flags = AuxReadFlags {
                    discarded_pulse: pc == 0x56DD56 || pc == 0x56DD68,
                    busy_poll: pc == 0xFC2120,
                    discarded_hw_misc: off == 0x830 && pc == 0x2DE7578,
                    discarded_clear: pc == 0x56C72A,
                };
                self.aux.read(&mut self.win, off, size, flags)
            }
            Dev::Gate => {
                if !self.gate_access_ok(off) && ![0x180F29A, 0x01E3C42C, 0x01E3C4D4].contains(&pc) {
                    crate::bail!("Clock-gate read outside verified discarded-load site");
                }
                if pc == 0x01E3C42C || pc == 0x01E3C4D4 {
                    return self.gate.read_rxf_discarded(off, size);
                }
                let cx8 = self.stmr_clock();
                self.gate.read(&mut self.win, off, size, cx8)
            }
            Dev::Refresh => self.refresh.read(off, size),
            Dev::Dmov => {
                let kind = match pc {
                    0x14EAE32 => DmovRead::StartStatus,
                    0x14EAE86 => DmovRead::StartFifo,
                    0x1E4182A | 0x1E41950 => DmovRead::DebugBit0,
                    0x14EAD7E => DmovRead::ChannelStatus,
                    0x14EAD84 => DmovRead::ChannelResult,
                    0x1E41B98 => DmovRead::CiDiscarded,
                    _ => DmovRead::Plain,
                };
                self.dmov.read(off, size, kind)
            }
            Dev::I2cCtl => self.i2c_control.read(off, size),
            Dev::Uim => self.uim.read(&mut self.win, off, size),
            Dev::UartDm => self.uartdm.read(off, size, pc),
            Dev::Co => self.co.read(off, size, now),
            Dev::Cgc(i) => {
                if LNA_DISCARDED_READS.iter().any(|(p, _)| *p == pc) {
                    return self.cgc[i].read_lna_discarded(off, size, pc);
                }
                let (next_at, requests) = (self.gstmr_next_at, self.gstmr_requests);
                self.cgc[i].read(&mut self.win, off, size, || {
                    let elapsed = now as i64 - (next_at as i64 - GSTMR_PERIOD as i64);
                    ((elapsed.max(0) * 5000 / GSTMR_PERIOD as i64).min(4999), requests)
                })
            }
        }
    }

    fn gate_access_ok(&self, off: u32) -> bool {
        ClockGate::stmr_event_word(off).is_some()
            || ClockGate::stmr_event_offset(off)
            || self.win.dl.owns(ClockGate::BASE + off)
            || ClockGate::stmr_latch_word(off)
    }

    fn write_device(&mut self, dev: Dev, off: u32, size: u32, value: u32, pc: u32) -> R<()> {
        let now = self.now;
        match dev {
            Dev::Usb => {
                if !self.usb.write_allowed(off, pc) {
                    crate::bail!("USB startup write outside verified HAL_hsusb_Write32");
                }
                self.usb.write(off, size, value)
            }
            Dev::Usb2 => self.usb2.write(off, size, value, pc),
            Dev::Sdcc => {
                self.sdcc.write(off, size, value)?;
                if !self.dmov.queued.is_empty() {
                    self.run_dmov()?;
                }
                Ok(())
            }
            Dev::Sdcc2 => self.sdcc2.write(off, size, value),
            Dev::Irq => {
                if off == 0xA68 {
                    return self.usb.write_phy_control(off, size, value, pc);
                }
                if off == 0xA38 || off == 0xA3C {
                    return self.qdsp.write_arm_control(off, size, pc);
                }
                let mut mem = Mem(&self.e);
                let r = self.irq.write(off, size, value, now, &mut mem);
                for t in self.irq.led_trace.finished.drain(..) {
                    self.led.transaction(&t);
                }
                r
            }
            Dev::Nand => self.nand.write(off, size, value, &mut self.irq.nand_status),
            Dev::Qdsp => self.qdsp.write(off, size, value),
            Dev::Mdsp => self.mdsp.write(off, size, value),
            Dev::Counter => {
                if off == 0x4C4 && pc != 0x2EE94D6 {
                    crate::bail!("Timer compare write outside verified site");
                }
                self.counter.write(off, size, value, now)
            }
            Dev::SGpio => self.sgpio.write(off, size, value),
            Dev::SPic => self.spic.write(off, size, value),
            Dev::Aux => {
                if off == 0xC && pc != 0x56DD5A && pc != 0x56DD6A {
                    crate::bail!("Clock pulse write outside verified sites");
                }
                self.aux.write(&mut self.win, off, size, value)
            }
            Dev::Gate => {
                let sites: [u32; 3] = if off == 0x970 { [0x180F3F0, 0x01E3C91E, 0x01E3C92C] } else { [0x180F2A0, 0x01E3C42E, 0x01E3C4D6] };
                if !self.gate_access_ok(off) && !sites.contains(&pc) {
                    crate::bail!("Clock-gate write outside verified full-store site");
                }
                let cx8 = self.stmr_clock();
                self.gate.write(&mut self.win, off, size, value, cx8)
            }
            Dev::Refresh => self.refresh.write(off, size, value),
            Dev::Dmov => {
                if Dmov::ci_offset(off) && pc != 0x1E41B94 && pc != 0x1E41B4E {
                    crate::bail!("DMOV CI write outside verified sites");
                }
                if off == 0x3D0 && pc != 0x1E4179A && pc != 0x1E417AC {
                    crate::bail!("DMOV device initialization write outside verified sites");
                }
                let kind = match pc {
                    0x1E41922 | 0x1E4196C => DmovWrite::Debug,
                    0x1E418BE | 0x1E41906 => DmovWrite::Channel,
                    _ => DmovWrite::Plain,
                };
                self.dmov.write(off, size, value, kind)?;
                if !self.dmov.flushes.is_empty() {
                    self.run_flushes()?;
                }
                if !self.dmov.queued.is_empty() {
                    self.run_dmov()?;
                }
                Ok(())
            }
            Dev::I2cCtl => self.i2c_control.write(off, size, value),
            Dev::Uim => self.uim.write(&mut self.win, off, size, value),
            Dev::UartDm => self.uartdm.write(off, size, value, pc),
            Dev::Co => self.co.write(off, size, value, now),
            Dev::Cgc(i) => self.cgc[i].write(&mut self.win, off, size, value),
        }
    }

    fn stmr_clock(&self) -> u64 {
        ((self.now as u128 * 307_200 * 100 / (128 * 32768)) % 307_200) as u64
    }

    // ------------------------------------------------------------------ service()

    fn deliver(&mut self) -> bool {
        armv5::enter_irq(&self.e);
        self.irq_entries += 1;
        trace!(self, ("{} I {:#x}\n", self.now, self.e.reg(uc::REG_LR).wrapping_sub(4)));
        self.resume = true;
        self.e.stop();
        true
    }

    fn group1_deliver(&mut self) -> bool {
        let (bank, bit) = pic_source_location(GPIO_GROUP1_VECTOR);
        let pic = &mut self.irq.single_pending;
        if self.spic.gpio_interrupt.irq_pending() && pic.pending.is_none() && pic.active.is_none() && self.irq.enable[bank] & (1 << bit) != 0 {
            let _ = pic.request(GPIO_GROUP1_VECTOR);
        }
        let pic = &self.irq.single_pending;
        if pic.pending == Some(GPIO_GROUP1_VECTOR) && pic.active.is_none() && pic.asserted(&self.irq.enable) && !masked(&self.e) {
            return self.deliver();
        }
        false
    }

    /// Level-held device request (MDDI, MA, MDP, mDSP pattern): request when free and enabled.
    fn pic_free_enabled(&self, vector: u32) -> bool {
        let (bank, bit) = pic_source_location(vector);
        let pic = &self.irq.single_pending;
        pic.pending.is_none() && pic.active.is_none() && self.irq.enable[bank] & (1 << bit) != 0
    }
    fn pic_ready(&self, vector: u32) -> bool {
        let pic = &self.irq.single_pending;
        pic.pending == Some(vector) && pic.active.is_none() && pic.asserted(&self.irq.enable) && !masked(&self.e)
    }

    /// Run queued data mover commands whose peripheral is ready (docs/SD_CARD_RU.md).
    /// CMD_PTR points to a pointer list (bit 31 = last pointer, bits 29..30 = 0: command list,
    /// address >> 3); a command list ends at the command with bit 31 (LC). Modes: 0 single
    /// (cmd, src, dst, len), 3 box (cmd, src, dst, row lengths, row counts, row offsets).
    /// Only memory and the SDCC FIFO are known endpoints; SDCC commands wait for its data path.
    fn run_dmov(&mut self) -> R<()> {
        let mut i = 0;
        while i < self.dmov.queued.len() {
            let (channel, ptr) = self.dmov.queued[i];
            let commands = self.dmov_commands(ptr)?;
            // UART1DM receive commands end only with a flush (stale event) or never.
            let ready = commands.iter().all(|c| {
                let (src, dst) = (c[1], c[2]);
                (!Sdcc::fifo_address(src) || self.sdcc.fifo_readable() > 0) && (!Sdcc::fifo_address(dst) || self.sdcc.fifo_writable())
                    && !UartDm::fifo_address(src)
            });
            if !ready {
                i += 1;
                continue;
            }
            for c in &commands {
                self.dmov_execute(c)?;
            }
            self.dmov.queued.remove(i);
            self.dmov.complete(channel);
        }
        Ok(())
    }
    /// FLUSH0 writes: a queued UART1DM receive command gets the latched bytes, row by row.
    fn run_flushes(&mut self) -> R<()> {
        for channel in std::mem::take(&mut self.dmov.flushes) {
            let Some(i) = self.dmov.queued.iter().position(|q| q.0 == channel) else {
                crate::bail!("DMOV flush of channel {channel} with no command queued");
            };
            let commands = self.dmov_commands(self.dmov.queued[i].1)?;
            if commands.len() != 1 || !UartDm::fifo_address(commands[0][1]) || commands[0][0] & 7 != 3 {
                crate::bail!("DMOV flush of channel {channel}: only a UART1DM receive box command is modeled");
            }
            let c = commands[0];
            let (rows, row_len, dst_step) = (c[4] & 0xFFFF, c[3] & 0xFFFF, c[5] & 0xFFFF);
            let data = self.uartdm.take_rx();
            if data.len() > (rows * row_len) as usize {
                crate::bail!("UART1DM receive of {} bytes exceeds the command", data.len());
            }
            for (r, chunk) in data.chunks(row_len as usize).enumerate() {
                Mem(&self.e).write_phys(c[2] + r as u32 * dst_step, chunk)?;
            }
            self.dmov.queued.remove(i);
            self.dmov.flushed(channel);
        }
        Ok(())
    }
    fn dmov_commands(&mut self, ptr: u32) -> R<Vec<[u32; 6]>> {
        let word = |m: &mut Self, a: u32| -> R<u32> {
            let b = Mem(&m.e).read_phys(a, 4)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let mut out = Vec::new();
        let mut p = ptr << 3;
        for _ in 0..64 {
            let pointer = word(self, p)?;
            if pointer >> 29 & 3 != 0 {
                crate::bail!("DMOV pointer {pointer:#x} at {p:#x}: only command lists are modeled");
            }
            let mut c = (pointer & 0x1FFF_FFFF) << 3;
            for _ in 0..256 {
                let cmd = word(self, c)?;
                let n = match cmd & 7 {
                    0 => 4,
                    3 => 6,
                    m => crate::bail!("DMOV command {cmd:#x} at {c:#x}: mode {m} is not modeled"),
                };
                let mut entry = [0u32; 6];
                for k in 0..n {
                    entry[k] = word(self, c + 4 * k as u32)?;
                }
                out.push(entry);
                c += 4 * n as u32;
                if cmd >> 31 != 0 {
                    break;
                }
            }
            if pointer >> 31 != 0 {
                return Ok(out);
            }
            p += 4;
        }
        crate::bail!("DMOV pointer list at {:#x} has no last pointer", ptr << 3)
    }
    fn dmov_execute(&mut self, c: &[u32; 6]) -> R<()> {
        let (cmd, src, dst) = (c[0], c[1], c[2]);
        // (rows, src row length, dst row length, src row step, dst row step)
        let (rows, src_len, dst_len, src_step, dst_step) = if cmd & 7 == 0 {
            (1, c[3] & 0xFFFF, c[3] & 0xFFFF, 0, 0)
        } else {
            (c[4] & 0xFFFF, c[3] >> 16, c[3] & 0xFFFF, c[5] >> 16, c[5] & 0xFFFF)
        };
        if src_len != dst_len || src_len % 4 != 0 || (c[4] >> 16 != rows && cmd & 7 == 3) {
            crate::bail!("DMOV command {:x?}: unequal rows or lengths", c);
        }
        for r in 0..rows {
            let (s, d) = (src + r * src_step, dst + r * dst_step);
            let mut data = Vec::with_capacity(src_len as usize);
            if s >= Sdcc::BASE && !Sdcc::fifo_address(s) || UartDm::fifo_address(s) {
                crate::bail!("DMOV command {:x?}: unknown source {s:#x}", c);
            }
            if Sdcc::fifo_address(s) {
                for _ in 0..src_len / 4 {
                    data.extend_from_slice(&self.sdcc.fifo_read_word()?.to_le_bytes());
                }
            } else {
                data = Mem(&self.e).read_phys(s, src_len as usize)?;
            }
            if UartDm::fifo_address(d) {
                self.uartdm.transmit(&data)?;
            } else if Sdcc::fifo_address(d) {
                for w in data.chunks(4) {
                    self.sdcc.fifo_write_word(u32::from_le_bytes([w[0], w[1], w[2], w[3]]))?;
                }
            } else if d >= Sdcc::BASE {
                // Device windows start at the SDCC; only its FIFO is a known endpoint.
                crate::bail!("DMOV command {:x?}: unknown destination {d:#x}", c);
            } else {
                Mem(&self.e).write_phys(d, &data)?;
            }
        }
        Ok(())
    }

    fn halt_skip(&mut self) {
        let now = self.now as i64;
        let mut candidates: Vec<i64> = vec![HALT_SKIP as i64, self.limit as i64 - now];
        let ticks = self.counter.ticks(self.now);
        if let Some(t) = self.counter.timer.ticks_until_due(ticks) {
            candidates.push(self.counter.instructions_until_tick(self.now, t) as i64);
        }
        candidates.push(self.gstmr_next_at as i64 - now);
        match self.touch_state.phase {
            Phase::Waiting => candidates.push(self.touch.at as i64 - now),
            Phase::Down => candidates.push(self.touch.release as i64 - now),
            Phase::Up => {}
        }
        match self.power_state.phase {
            Phase::Waiting => candidates.push(self.power.at as i64 - now),
            Phase::Down => candidates.push(self.power.release as i64 - now),
            Phase::Up => {}
        }
        if (now as u64) < self.cover.at && (self.sgpio.input_bits[0] & COVER_GPIO_BIT != 0) != (self.cover.level != 0) {
            candidates.push(self.cover.at as i64 - now);
        }
        match self.key_state.phase {
            Phase::Waiting => candidates.push(self.key.at as i64 - now),
            Phase::Down => candidates.push(self.key.release as i64 - now),
            Phase::Up => {}
        }
        let drain = self.co.fifo_activity as i64 + self.co.irq_delay as i64 - now;
        if drain > 0 {
            candidates.push(drain);
        }
        if let Some(due) = self.irq.mddi.completion_due {
            if due as i64 > now {
                candidates.push(due as i64 - now);
            }
        }
        let skip = *candidates.iter().min().unwrap();
        let pic = &self.irq.single_pending;
        if pic.pending.is_some() || pic.active.is_some() || skip <= 0 {
            return;
        }
        self.now += skip as u64;
        self.halt_skips += 1;
        self.halt_skipped += skip as u64;
    }

    /// run.py service(): true when it stopped or redirected execution.
    fn service(&mut self, address: u32) -> bool {
        if std::mem::take(&mut self.irq.halt_request) {
            self.halt_skip();
        }
        if self.qdsp.boot_pending {
            let mut mem = Mem(&self.e);
            if let Err(Unsupported(e)) = self.qdsp.service_boot(&mut mem) {
                self.fail("unsupported_qdsp_boot", format!("pc {address:#x}: {e}"));
                return true;
            }
        }
        if self.mdsp.start_pending || self.mdsp.mailbox_pending || self.mdsp.sync_pending {
            let mut mem = Mem(&self.e);
            let r = self.mdsp.service_start(&mut mem).and_then(|_| self.mdsp.service_mailbox(&mut mem)).and_then(|_| self.mdsp.service_sync(&mut mem));
            if let Err(Unsupported(e)) = r {
                self.fail("unsupported_mdsp_start", format!("pc {address:#x}: {e}"));
                return true;
            }
        }
        if let Some(nv) = self.nv.as_mut() {
            if nv.service(&self.e, address) {
                return true;
            }
        }
        // MDDI host, any boundary.
        if self.irq.mddi.completion_due.is_some() {
            self.irq.mddi.complete_due(self.now);
        }
        if self.irq.mddi.irq_pending() && self.pic_free_enabled(Mddi::PIC_VECTOR) && !masked(&self.e) {
            let _ = self.irq.single_pending.request(Mddi::PIC_VECTOR);
        }
        if self.pic_ready(Mddi::PIC_VECTOR) {
            self.irq.mddi.irqs += 1;
            return self.deliver();
        }
        // Yamaha MA interrupt on primary GPIO 38.
        if self.co.irq_asserted(self.now) && self.irq.gpio_interrupt.pending_bits(MA_GPIO_STATUS) & MA_GPIO_BIT == 0 {
            self.irq.gpio_interrupt.raise_pending(MA_GPIO_STATUS, MA_GPIO_BIT);
        }
        if self.irq.gpio_interrupt.irq_pending() && self.pic_free_enabled(MA_GPIO_VECTOR) {
            let _ = self.irq.single_pending.request(MA_GPIO_VECTOR);
        }
        if self.pic_ready(MA_GPIO_VECTOR) {
            return self.deliver();
        }
        // Power key (PMIC open-drain IRQ on GPIO 40).
        {
            let now = self.now;
            let pmic = &mut self.counter.ssbi.pmic;
            let st = &mut self.power_state;
            if st.phase == Phase::Up && self.power.at > st.released_at {
                st.phase = Phase::Waiting;
            }
            if st.phase == Phase::Waiting && now >= self.power.at {
                pmic.power_key(true);
                st.phase = Phase::Down;
            } else if st.phase == Phase::Down && now >= self.power.release {
                pmic.power_key(false);
                st.phase = Phase::Up;
                st.released_at = now;
            }
            let level = !pmic.irq_asserted();
            gpio_trigger(&mut self.spic.gpio_interrupt, PMIC_GPIO_BIT, level, st.level, PMIC_GPIO_STATUS, PMIC_TRIGGER_EDGE, PMIC_TRIGGER_POLARITY);
            st.level = Some(level);
            if self.group1_deliver() {
                self.power_state.irq_entries += 1;
                return true;
            }
        }
        // Camera cover switch (GPIO 41).
        {
            let now = self.now;
            let bits = self.sgpio.input_bits[0];
            if now >= self.cover.at && (bits & COVER_GPIO_BIT != 0) != (self.cover.level != 0) {
                self.sgpio.input_bits[0] = bits ^ COVER_GPIO_BIT;
            }
            let level = self.sgpio.input_bits[0] & COVER_GPIO_BIT != 0;
            gpio_trigger(&mut self.spic.gpio_interrupt, COVER_GPIO_BIT, level, self.cover_state.level, PMIC_GPIO_STATUS, PMIC_TRIGGER_EDGE, PMIC_TRIGGER_POLARITY);
            self.cover_state.level = Some(level);
            if self.group1_deliver() {
                self.cover_state.irq_entries += 1;
                return true;
            }
        }
        // Side-key matrix.
        {
            let now = self.now;
            let st = &mut self.key_state;
            if st.phase == Phase::Up && self.key.at > st.released_at {
                st.phase = Phase::Waiting;
            }
            if st.phase == Phase::Waiting && now >= self.key.at {
                self.spic.key_down = key_matrix(self.key.key);
                st.phase = Phase::Down;
            } else if st.phase == Phase::Down && now >= self.key.release {
                self.spic.key_down = None;
                st.phase = Phase::Up;
                st.released_at = now;
            }
            let rows = self.spic.bank6_value(&self.sgpio.latches);
            for (i, (row, irq_bit)) in KEY_ROW_IRQ_BITS.iter().enumerate() {
                let level = rows & row != 0;
                gpio_trigger(&mut self.spic.gpio_interrupt, *irq_bit, level, self.key_state.levels[i], TOUCH_GPIO_STATUS, TOUCH_TRIGGER_EDGE, TOUCH_TRIGGER_POLARITY);
                self.key_state.levels[i] = Some(level);
            }
            if self.group1_deliver() {
                self.key_state.irq_entries += 1;
                return true;
            }
        }
        // Touch (TSC2007 PENIRQ on GPIO 65).
        {
            let now = self.now;
            let st = &mut self.touch_state;
            if st.phase == Phase::Up && self.touch.at > st.released_at {
                st.phase = Phase::Waiting;
            }
            let tsc = &mut self.irq.i2c.tsc;
            if st.phase == Phase::Waiting && now >= self.touch.at {
                tsc.press(self.touch.x, self.touch.y, self.touch.z1, self.touch.z2);
                self.sgpio.input_bits[1] &= !TOUCH_PEN_BIT;
                st.phase = Phase::Down;
            } else if st.phase == Phase::Down && now >= self.touch.release {
                tsc.release();
                self.sgpio.input_bits[1] |= TOUCH_PEN_BIT;
                st.phase = Phase::Up;
                st.released_at = now;
            } else if st.phase == Phase::Down && self.touch.path.len() >= 2 {
                let (x, y) = self.touch.drag_position(now);
                tsc.press(x, y, self.touch.z1, self.touch.z2);
            } else if st.phase == Phase::Down {
                // A held touch from the window follows the mouse (same values otherwise).
                tsc.press(self.touch.x, self.touch.y, self.touch.z1, self.touch.z2);
            }
            let level = self.sgpio.input_bits[1] & TOUCH_PEN_BIT != 0;
            gpio_trigger(&mut self.spic.gpio_interrupt, TOUCH_PEN_BIT, level, self.touch_state.level, TOUCH_GPIO_STATUS, TOUCH_TRIGGER_EDGE, TOUCH_TRIGGER_POLARITY);
            self.touch_state.level = Some(level);
            if self.group1_deliver() {
                self.touch_state.irq_entries += 1;
                return true;
            }
        }
        // MDP script done.
        if self.irq.mdp.irq_pending || self.irq.single_pending.pending == Some(Mdp::PIC_VECTOR) {
            if self.irq.mdp.irq_pending && self.pic_free_enabled(Mdp::PIC_VECTOR) {
                let _ = self.irq.single_pending.request(Mdp::PIC_VECTOR);
                self.irq.mdp.irq_pending = false;
            }
            if self.pic_ready(Mdp::PIC_VECTOR) {
                self.irq.mdp.irqs += 1;
                return self.deliver();
            }
        }
        // mDSP module acknowledgement.
        if self.mdsp.irq_pending && self.pic_free_enabled(Mdsp::PIC_VECTOR) {
            let _ = self.irq.single_pending.request(Mdsp::PIC_VECTOR);
            self.mdsp.irq_pending = false;
        }
        if self.pic_ready(Mdsp::PIC_VECTOR) {
            self.mdsp.irqs += 1;
            return self.deliver();
        }
        // UIM probe card (only with --uim-card): RX level/stale through vector 31 and group 0x448.
        if self.uim.irq_pending() && self.irq.group_word(Uim::GROUP_WORD) & Uim::GROUP_BIT != 0 && self.pic_free_enabled(Uim::PIC_VECTOR) {
            let _ = self.irq.single_pending.request(Uim::PIC_VECTOR);
        }
        if self.uim.card && self.pic_ready(Uim::PIC_VECTOR) {
            return self.deliver();
        }
        // UART1DM (option --bluetooth): stale and TX ready through the same vector 31, bit 0.
        if self.bluetooth {
            if self.uartdm.irq_pending() && self.irq.group_word(UartDm::GROUP_WORD) & UartDm::GROUP_BIT != 0 && self.pic_free_enabled(UartDm::PIC_VECTOR) {
                let _ = self.irq.single_pending.request(UartDm::PIC_VECTOR);
            }
            if self.pic_ready(UartDm::PIC_VECTOR) {
                return self.deliver();
            }
        }
        // Memory card controller (PROGDONE and other enabled status bits): sdcc_ctrl0_isr.
        if self.sdcc.irq_pending() && self.irq.group_word(Sdcc::GROUP_ENABLE) & Sdcc::GROUP_BIT != 0 && self.pic_free_enabled(Sdcc::PIC_VECTOR) {
            let _ = self.irq.single_pending.request(Sdcc::PIC_VECTOR);
        }
        if self.sdcc.card.is_some() && self.pic_ready(Sdcc::PIC_VECTOR) {
            return self.deliver();
        }
        // Data mover results (memory card DMA): dmov_dev0_isr.
        if self.dmov.irq_pending() && self.pic_free_enabled(Dmov::PIC_VECTOR) {
            let _ = self.irq.single_pending.request(Dmov::PIC_VECTOR);
        }
        if self.dmov.commands_done != 0 && self.pic_ready(Dmov::PIC_VECTOR) {
            return self.deliver();
        }
        // WCDMA STMR events.
        if self.now >= self.stmr_next_check {
            self.stmr_next_check = self.now + STMR_EVENT_CHECK;
            let cx8 = self.stmr_clock();
            if let Some(previous) = self.stmr_cx8 {
                self.gate.stmr_event_step(previous, cx8);
            }
            self.stmr_cx8 = Some(cx8);
        }
        {
            let status = self.gate.stmr_event_status;
            let pic = &self.irq.single_pending;
            if status.iter().any(|s| *s != 0) && pic.pending.is_none() && pic.active.is_none() {
                for (index, line) in STMR_EVENT_LINES.iter().enumerate() {
                    let (bank, bit) = pic_source_location(line.source);
                    if status[index] != 0 && self.irq.enable[bank] & (1 << bit) != 0 {
                        let _ = self.irq.single_pending.request(line.source);
                        break;
                    }
                }
            }
            let pending = self.irq.single_pending.pending;
            if let Some(p) = pending {
                if STMR_EVENT_LINES.iter().any(|l| l.source == p) && self.pic_ready(p) {
                    return self.deliver();
                }
            }
        }
        // GSTMR frame tick.
        if self.now >= self.gstmr_next_at && self.pic_free_enabled(GSTMR_IRQ_SOURCE) {
            let _ = self.irq.single_pending.request(GSTMR_IRQ_SOURCE);
            self.gstmr_requests += 1;
            self.gstmr_next_at = self.now + GSTMR_PERIOD;
        }
        if self.pic_ready(GSTMR_IRQ_SOURCE) {
            return self.deliver();
        }
        // Slow-counter compare timer.
        {
            let ticks = self.counter.ticks(self.now);
            let pic = &self.irq.single_pending;
            if self.counter.timer.due(ticks) && pic.pending.is_none() && pic.active.is_none() {
                let _ = self.irq.single_pending.request(TIMER_IRQ_SOURCE);
                self.counter.timer.expire();
            }
            if self.pic_ready(TIMER_IRQ_SOURCE) {
                return self.deliver();
            }
        }
        false
    }

    // ------------------------------------------------------------------ address checks

    fn guest_bytes(&self, address: u32, n: usize) -> Option<Vec<u8>> {
        Mem(&self.e).read_virt(address, n).ok()
    }

    fn address_checks(&mut self, address: u32) -> bool {
        if let Some((_, value)) = FUNCTION_RETURNS.iter().find(|(a, _)| *a == address) {
            let lr = self.e.reg(uc::REG_LR);
            self.e.set_reg(uc::REG_R0, *value);
            self.e.set_reg(uc::REG_PC, lr);
            self.resume = true;
            self.e.stop();
            return true;
        }
        if address == GUARDED_RETURN.0 {
            let code: Vec<u8> = (0..GUARDED_RETURN.2.len()).step_by(2).map(|i| u8::from_str_radix(&GUARDED_RETURN.2[i..i + 2], 16).unwrap()).collect();
            if self.guest_bytes(address, code.len()).as_deref() == Some(&code[..]) {
                let lr = self.e.reg(uc::REG_LR);
                self.e.set_reg(uc::REG_R0, GUARDED_RETURN.1);
                self.e.set_reg(uc::REG_PC, lr);
                self.resume = true;
                self.e.stop();
                return true;
            }
        }
        if address == MDP_DISP_UPDATE {
            self.watch_hits += 1;
            if let Some(mut cb) = self.on_watch.take() {
                cb(&self.e, self.now);
                self.on_watch = Some(cb);
            }
        }
        if self.entries.contains(&address) {
            self.entries.remove(&address);
        }
        false
    }

    // ------------------------------------------------------------------ hooks

    fn block(&mut self, address: u32, size: u32) {
        let pic = &self.irq.single_pending;
        if !self.guest_call && (self.now >= self.service_due || (pic.pending.is_some() && pic.active.is_none() && !masked(&self.e))) {
            self.service_due = self.now + FAST_SERVICE;
            if self.service(address) {
                return;
            }
        }
        let count = match self.block_counts.get(&(address, size)) {
            Some(c) => *c,
            None => {
                let mut count = size / 4;
                if self.e.reg(uc::REG_CPSR) & 32 != 0 {
                    count = match armv5::translate(&self.e, address).ok().and_then(|p| {
                        let mut raw = vec![0u8; size as usize];
                        self.e.mem_read(p as u64, &mut raw).ok().map(|_| raw)
                    }) {
                        Some(raw) => {
                            let (mut c, mut offset) = (0, 0usize);
                            while offset < size as usize {
                                let first = if offset + 1 < size as usize { raw[offset] as u32 | (raw[offset + 1] as u32) << 8 } else { 0 };
                                offset += if matches!(first >> 11, 0b11101 | 0b11110 | 0b11111) { 4 } else { 2 };
                                c += 1;
                            }
                            c
                        }
                        None => size / 2,
                    };
                }
                self.block_counts.insert((address, size), count);
                count
            }
        };
        if self.trace_blocks {
            trace!(self, ("{} B {:#010x} {} {}\n", self.now, address, size, count));
        }
        if let Some((seen, file)) = self.coverage.as_mut() {
            if seen.insert(address) {
                use std::io::Write;
                let _ = writeln!(file, "{} {:#010x}", self.now, address);
            }
        }
        self.now += count as u64;
        if self.turbo && !self.guest_call && self.now >= self.batch_end {
            self.e.stop();
        }
    }

    fn point(&mut self, address: u32) {
        if IDLE_SKIP_PCS.contains(&address) {
            self.irq.halt_request = true;
        }
        if self.service(address) {
            return;
        }
        self.address_checks(address);
    }

    fn interrupt(&mut self, number: u32) {
        trace!(self, ("{} X {} {:#010x}\n", self.now, number, self.e.reg(uc::REG_PC)));
        if (1..=4).contains(&number) {
            self.exceptions[number as usize] += 1;
        }
        match armv5::enter_exception(&self.e, number) {
            Ok(()) => {
                self.resume = true;
                self.stop = "instruction_budget".into();
                // run.py: only the light SVC path returns without emu_stop.
                if number != 2 {
                    self.e.stop();
                }
            }
            Err(error) => {
                self.stop = "cpu_exception".into();
                self.stop_detail = Some(format!("exception {number} at {:#x}: {error}", self.e.reg(uc::REG_PC)));
                self.e.stop();
            }
        }
    }

    fn undefined_trap(&mut self) -> bool {
        let pc = self.e.reg(uc::REG_PC);
        let thumb = self.e.reg(uc::REG_CPSR) & 32 != 0;
        let Ok(p) = armv5::translate(&self.e, pc) else { return false };
        let mut raw = vec![0u8; if thumb { 2 } else { 4 }];
        if self.e.mem_read(p as u64, &mut raw).is_err() || !armv5::is_permanently_undefined(&raw, thumb) {
            return false;
        }
        if armv5::enter_exception(&self.e, 1).is_err() {
            return false;
        }
        self.exceptions[1] += 1;
        true
    }

    // ------------------------------------------------------------------ batch loop

    /// Run until `until` instructions (or the limit); false when the run ended.
    /// Raw-pointer use: Unicorn re-enters the machine through hooks during emu_start, so no
    /// `&mut Machine` is held across that call.
    pub unsafe fn run_until(m: *mut Machine, until: u64) -> bool {
        loop {
            if (*m).now >= (*m).limit {
                if (*m).stop == "instruction_budget" {
                    (*m).stop = "instruction_limit".into();
                }
                return false;
            }
            if (*m).now >= until {
                return true;
            }
            if std::mem::take(&mut (*m).efs_due) {
                (*m).run_efs_jobs();
            }
            (*m).resume = false;
            let pc = (*m).e.reg(uc::REG_PC);
            if !(*m).service(pc) {
                let batch = FAST_BATCH.min((*m).limit - (*m).now);
                if batch == 0 {
                    continue;
                }
                let (raw, begin) = ((*m).e.raw, (*m).begin);
                if (*m).trace_blocks {
                    trace!((*m), ("{} S {:#010x} {}\n", (*m).now, begin, batch));
                }
                (*m).batch_end = (*m).now + batch;
                let count = if (*m).turbo { 0 } else { batch as usize };
                let result = Engine::from_raw(raw).start(begin, count);
                if let Err(error) = result {
                    if !(error.0 == uc::UC_ERR_INSN_INVALID && (*m).undefined_trap()) {
                        (*m).stop_detail.get_or_insert(error.to_string());
                        if (*m).stop == "instruction_budget" {
                            (*m).stop = "backend_error".into();
                        }
                        return false;
                    }
                    (*m).resume = true;
                }
                if !(*m).resume && (*m).stop == "instruction_budget" {
                    (*m).resume = true;
                }
            } else if !(*m).resume && (*m).stop == "instruction_budget" {
                // A redirect at a batch boundary (NV read override writes PC without emu_stop):
                // continue at the new PC; failures change `stop` and still end the run.
                (*m).resume = true;
            }
            if !(*m).resume {
                return false;
            }
            let e = &(*m).e;
            (*m).begin = e.reg(uc::REG_PC) | if e.reg(uc::REG_CPSR) & 32 != 0 { 1 } else { 0 };
        }
    }
}

// ------------------------------------------------------------------ host EFS jobs

impl Machine {
    /// Guest virtual write through the page tables, 1 KiB pages at a time.
    fn write_virt(&mut self, mut address: u32, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let chunk = data.len().min(0x400 - (address & 0x3FF) as usize);
            let physical = armv5::translate(&self.e, address)?;
            self.e.mem_write(physical as u64, &data[..chunk]).map_err(|e| e.to_string())?;
            address = address.wrapping_add(chunk as u32);
            data = &data[chunk..];
        }
        Ok(())
    }

    /// Call a firmware function (Thumb) with up to four arguments on the current task's
    /// stack; returns r0. The caller saves and restores the CPU context.
    fn guest_call(&mut self, function: u32, args: &[u32]) -> Result<u32, String> {
        use crate::efs::SENTINEL;
        for i in 0..4 {
            self.e.set_reg(uc::REG_R0 + i as i32, args.get(i).copied().unwrap_or(0));
        }
        self.e.set_reg(uc::REG_LR, SENTINEL | 1);
        let start = self.now;
        let mut begin = function | 1;
        self.guest_call = true;
        let result = loop {
            let budget = 200_000_000u64.saturating_sub(self.now - start);
            if budget == 0 {
                break Err(format!("{function:#x}: no return within 200M instructions"));
            }
            if let Err(e) = self.e.start_until(begin, SENTINEL, budget.min(20_000_000) as usize) {
                break Err(format!("{function:#x}: {e}"));
            }
            let pc = self.e.reg(uc::REG_PC);
            if pc == SENTINEL {
                break Ok(self.e.reg(uc::REG_R0));
            }
            if self.stop != "instruction_budget" {
                break Err(format!("{function:#x}: run stopped ({}) at {pc:#x}", self.stop));
            }
            begin = pc | if self.e.reg(uc::REG_CPSR) & 32 != 0 { 1 } else { 0 };
        };
        self.guest_call = false;
        result
    }

    fn read_guest_string(&mut self, address: u32) -> String {
        Mem(&self.e).read_virt(address, 256).ok()
            .map(|raw| String::from_utf8_lossy(&raw[..raw.iter().position(|b| *b == 0).unwrap_or(raw.len())]).into_owned())
            .unwrap_or_default()
    }

    fn efs_job(&mut self, job: &crate::efs::EfsJob) -> Result<String, String> {
        use crate::efs::*;
        const CHUNK: usize = 0x1000;
        let path = match job {
            EfsJob::Put { guest, .. } | EfsJob::Get { guest, .. } | EfsJob::Mkdir { guest } | EfsJob::List { guest } => guest.clone(),
        };
        let buf = self.guest_call(MALLOC, &[(path.len() + 1 + CHUNK) as u32])?;
        if buf == 0 {
            return Err("malloc returned 0".into());
        }
        let name = buf;
        let data = buf + path.len() as u32 + 1;
        let mut text = path.clone().into_bytes();
        text.push(0);
        let result = (|| -> Result<String, String> {
            self.write_virt(name, &text)?;
            match job {
                EfsJob::Mkdir { .. } => {
                    let r = self.guest_call(EFS_MKDIR, &[name, 0o755])? as i32;
                    Ok(format!("mkdir {path}: {r}"))
                }
                EfsJob::Put { host, .. } => {
                    let bytes = std::fs::read(host).map_err(|e| format!("{}: {e}", host.display()))?;
                    let fd = self.guest_call(EFS_OPEN, &[name, O_WRONLY | O_CREAT | O_TRUNC, 0o644])? as i32;
                    if fd < 0 {
                        return Err(format!("efs_open {path}: {fd}"));
                    }
                    let mut written = 0usize;
                    for piece in bytes.chunks(CHUNK) {
                        self.write_virt(data, piece)?;
                        let n = self.guest_call(EFS_WRITE, &[fd as u32, data, piece.len() as u32])? as i32;
                        if n != piece.len() as i32 {
                            self.guest_call(EFS_CLOSE, &[fd as u32])?;
                            return Err(format!("efs_write {path}: {n} after {written} bytes"));
                        }
                        written += piece.len();
                    }
                    let c = self.guest_call(EFS_CLOSE, &[fd as u32])? as i32;
                    Ok(format!("put {} -> {path}: {written} bytes, close {c}", host.display()))
                }
                EfsJob::Get { host, .. } => {
                    let fd = self.guest_call(EFS_OPEN, &[name, O_RDONLY, 0])? as i32;
                    if fd < 0 {
                        return Err(format!("efs_open {path}: {fd}"));
                    }
                    let mut out = Vec::new();
                    loop {
                        let n = self.guest_call(EFS_READ, &[fd as u32, data, CHUNK as u32])? as i32;
                        if n <= 0 {
                            break;
                        }
                        out.extend(Mem(&self.e).read_virt(data, n as usize).map_err(|e| e.0)?);
                    }
                    self.guest_call(EFS_CLOSE, &[fd as u32])?;
                    std::fs::write(host, &out).map_err(|e| format!("{}: {e}", host.display()))?;
                    Ok(format!("get {path} -> {}: {} bytes", host.display(), out.len()))
                }
                EfsJob::List { .. } => {
                    let dir = self.guest_call(EFS_OPENDIR, &[name])?;
                    if dir == 0 {
                        return Err(format!("efs_opendir {path}: NULL"));
                    }
                    let mut names = Vec::new();
                    loop {
                        let entry = self.guest_call(EFS_READDIR, &[dir])?;
                        if entry == 0 || names.len() >= 1000 {
                            break;
                        }
                        names.push(self.read_guest_string(entry));
                    }
                    self.guest_call(EFS_CLOSEDIR, &[dir])?;
                    Ok(format!("ls {path}: {}", names.join(" | ")))
                }
            }
        })();
        self.guest_call(FREE, &[buf])?;
        result
    }

    /// Run all queued host EFS jobs in the context of the task that entered efs_open.
    fn run_efs_jobs(&mut self) {
        let context = match self.e.context_save() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("efs: context save failed: {e}");
                return;
            }
        };
        let sp = self.e.reg(uc::REG_SP);
        while let Some(job) = self.efs_jobs.pop_front() {
            self.e.set_reg(uc::REG_SP, (sp - 0x40) & !7);
            match self.efs_job(&job) {
                Ok(line) => eprintln!("efs: {line}"),
                Err(e) => {
                    eprintln!("efs: {job:?} failed: {e}");
                    if e.contains("run stopped") || e.contains("no return") {
                        self.efs_jobs.clear();
                    }
                }
            }
        }
        if let Err(e) = self.e.context_restore(&context) {
            eprintln!("efs: context restore failed: {e}");
        }
    }
}

// ------------------------------------------------------------------ snapshots

const SNAP_MAGIC: &[u8; 8] = b"SKYSNAPB";
/// Banked register sets: sys (= usr), fiq, irq, svc, abt, und.
const CPU_MODES: [u32; 6] = [0x1F, 0x11, 0x12, 0x13, 0x17, 0x1B];
/// ARM926 CP15 state (crn, crm, opc1, opc2): TTBR, DACR, DFSR, IFSR, FAR, FCSEIDR, CONTEXTIDR;
/// SCTLR last, so its write (which flushes the TLB) sees the restored tables.
const CP15_STATE: [(u32, u32, u32, u32); 8] = [(2, 0, 0, 0), (3, 0, 0, 0), (5, 0, 0, 0), (5, 0, 0, 1), (6, 0, 0, 0), (13, 0, 0, 0), (13, 0, 0, 1), (1, 0, 0, 0)];

const PAGE: usize = 4096;

fn page_hash(page: &[u8]) -> u64 {
    let (mut a, mut b) = (0x9E37_79B9_7F4A_7C15u64, 0xC2B2_AE3D_27D4_EB4Fu64);
    for word in page.chunks_exact(16) {
        a = (a ^ u64::from_le_bytes(word[..8].try_into().unwrap())).wrapping_mul(0xFF51_AFD7_ED55_8CCD).rotate_left(29);
        b = (b ^ u64::from_le_bytes(word[8..].try_into().unwrap())).wrapping_mul(0xC4CE_B9FE_1A85_EC53).rotate_left(31);
    }
    a ^ b.rotate_left(17)
}

fn firmware_tag(fw: &Firmware) -> u64 {
    fw.tag()
}

/// Bytes compared at each hook site between a modified image and the reference S0189128.
const SITE_BYTES: usize = 16;

impl Machine {
    /// Insert the UIM probe card (`--uim-card`, docs/UIM_CARD_PROBE_RU.md).
    /// Start the PMIC RTC at `seconds` (GPS-epoch seconds as the firmware reads them).
    pub fn set_rtc(&mut self, seconds: u32) {
        let pmic = &mut self.counter.ssbi.pmic;
        pmic.rtc_offset = Some(seconds);
        pmic.values.insert(0x25, 0x80); // hypothesis: RTC_CTRL bit 7 = RTC running across power-off
    }
    /// Modified firmware: hooks whose code differs from the reference image are switched off
    /// (they were written for S0189128 code at those addresses). Call before attach().
    /// Returns the disabled sites with names, for the window and the console.
    pub fn disable_changed_sites(&mut self, fw: &Firmware, reference: &Firmware) -> Vec<String> {
        // Sites outside the file segments (code copied at run time) compare as None == None.
        let same = |a: u32| fw.bytes_at(a & !1, SITE_BYTES) == reference.bytes_at(a & !1, SITE_BYTES);
        let mut off = Vec::new();
        let named: [(u32, &str); 7] = [(DISP_ON, "disp_on"), (DISP_OFF, "disp_off"), (ASSERT_CONFIRM_MSG, "assert_confirm_msg"),
                                       (LOCAL_TIME_ZONE_SITE, "PAL_tmr_GetLocalTime"), (MDP_DISP_UPDATE, "mdp_disp_update"),
                                       (RDM_ISSUE_OPENS_SITE, "rdm_issue_opens"), (crate::efs::EFS_OPEN, "efs_open")];
        for (a, name) in named {
            if !same(a) {
                self.disabled.insert(a);
                off.push(format!("{a:#010x} {name}"));
            }
        }
        for a in self.points.clone() {
            if !same(a) {
                self.points.remove(&a);
                if self.disabled.insert(a) {
                    off.push(format!("{a:#010x} точка сервиса"));
                }
            }
        }
        for &a in GUARD_SITES.iter() {
            if !same(a) && self.disabled.insert(a) {
                off.push(format!("{a:#010x} точка синхронизации"));
            }
        }
        // NV override: both entry points and the item table must be the reference ones.
        let table_same = fw.bytes_at(nv::ITEM_TABLE, 0x100) == reference.bytes_at(nv::ITEM_TABLE, 0x100);
        if self.nv.is_some() && (!table_same || self.disabled.contains(&nv::READ_ITEM) || self.disabled.contains(&nv::WRITE_ITEM)) {
            self.nv = None;
            self.points.remove(&nv::READ_ITEM);
            self.points.remove(&nv::WRITE_ITEM);
            off.push("подмена NV (nv_dump.json) выключена".into());
        }
        off
    }
    /// Memory card in the slot at power-on (`--sd-card`).
    pub fn insert_memory_card(&mut self, image: Option<std::path::PathBuf>) {
        self.irq.set_memory_card_detect(true);
        self.sdcc.insert_card(image);
    }
    /// Memory card switch at power-on (the window restarts the phone for it): a freshly
    /// formatted card in, or the slot empty.
    pub fn set_memory_card(&mut self, inserted: bool) {
        if inserted == self.memory_card_inserted() {
            return;
        }
        if inserted {
            self.insert_memory_card(None);
        } else {
            self.irq.set_memory_card_detect(false);
            self.sdcc.remove_card();
        }
    }
    /// Bluetooth controller (`--bluetooth`): RDM map hypothesis and the UART1DM model. Call before attach().
    pub fn enable_bluetooth(&mut self) {
        self.bluetooth = true;
    }
    pub fn bluetooth_enabled(&self) -> bool {
        self.bluetooth
    }
    pub fn bluetooth_log(&self) -> &[String] {
        &self.uartdm.soc.log
    }
    pub fn memory_card_inserted(&self) -> bool {
        self.sdcc.card.is_some()
    }
    pub fn memory_card_log(&self) -> &[String] {
        self.sdcc.card.as_ref().map(|c| c.log.as_slice()).unwrap_or(&[])
    }
    pub fn insert_probe_card(&mut self) {
        self.uim.card = true;
        self.uim.inserted = true;
    }
    pub fn set_probe_imsi(&mut self, digits: &str) -> Result<(), String> {
        self.uim.set_probe_imsi(digits)
    }
    /// SIM switch: the card model on, the card in or out of the slot.
    pub fn set_sim(&mut self, inserted: bool) {
        self.uim.set_inserted(inserted);
    }
    pub fn sim_inserted(&self) -> bool {
        self.uim.card && self.uim.inserted
    }
    pub fn uim_log(&self) -> &[String] {
        &self.uim.log
    }

    /// Guest RAM regions (everything mapped except the device windows).
    fn ram_regions(&self) -> Result<Vec<(u64, u64)>, String> {
        let windows: BTreeSet<u64> = self.cookies.iter().map(|c| c.base as u64).collect();
        let regions = self.e.mem_regions().map_err(|e| e.to_string())?;
        Ok(regions.iter().filter(|r| !windows.contains(&r.begin)).map(|r| (r.begin, r.end - r.begin + 1)).collect())
    }

    fn page_hashes(&self) -> Result<Vec<(u64, Vec<u64>)>, String> {
        let mut out = Vec::new();
        for (begin, size) in self.ram_regions()? {
            let mut data = vec![0u8; size as usize];
            self.e.mem_read(begin, &mut data).map_err(|x| format!("read {begin:#x}: {x}"))?;
            out.push((begin, data.chunks(PAGE).map(page_hash).collect()));
        }
        Ok(out)
    }

    fn put_state(&self, w: &mut Vec<u8>) {
        crate::snap_put!(w; self.now, self.stop, self.stop_detail, self.resume, self.begin,
            self.irq, self.usb, self.usb2, self.sdcc, self.sdcc2, self.nand, self.qdsp, self.mdsp, self.counter, self.sgpio,
            self.spic, self.aux, self.gate, self.refresh, self.dmov, self.i2c_control, self.uim, self.uartdm, self.bluetooth, self.co,
            self.win, self.led, self.service_due, self.batch_end, self.gstmr_next_at, self.gstmr_requests,
            self.stmr_cx8, self.stmr_next_check, self.touch, self.key, self.power, self.cover, self.touch_state,
            self.key_state, self.power_state, self.cover_state, self.irq_entries, self.exceptions, self.halt_skips,
            self.halt_skipped, self.watch_hits, self.display_on, self.guest_assert);
        for c in &self.cgc {
            c.put(w);
        }
        match &self.nv {
            None => false.put(w),
            Some(nv) => {
                true.put(w);
                nv.put(w);
            }
        }
    }

    fn get_state(&mut self, r: &mut Reader) -> Result<(), String> {
        crate::snap_get!(r; self.now, self.stop, self.stop_detail, self.resume, self.begin,
            self.irq, self.usb, self.usb2, self.sdcc, self.sdcc2, self.nand, self.qdsp, self.mdsp, self.counter, self.sgpio,
            self.spic, self.aux, self.gate, self.refresh, self.dmov, self.i2c_control, self.uim, self.uartdm, self.bluetooth, self.co,
            self.win, self.led, self.service_due, self.batch_end, self.gstmr_next_at, self.gstmr_requests,
            self.stmr_cx8, self.stmr_next_check, self.touch, self.key, self.power, self.cover, self.touch_state,
            self.key_state, self.power_state, self.cover_state, self.irq_entries, self.exceptions, self.halt_skips,
            self.halt_skipped, self.watch_hits, self.display_on, self.guest_assert);
        for c in self.cgc.iter_mut() {
            c.get(r)?;
        }
        let mut has_nv = false;
        has_nv.get(r)?;
        match (has_nv, self.nv.as_mut()) {
            (false, None) => Ok(()),
            (true, Some(nv)) => nv.get(r),
            (true, None) => Err("snapshot was taken with the NV override; start with nv_dump.json".into()),
            (false, Some(_)) => Err("snapshot was taken without the NV override; start with --no-nv".into()),
        }
    }

    /// Whole machine state; take it between batches (after run_until returned).
    /// `extra` is frontend data (the last frame) given back by load_snapshot.
    pub fn save_snapshot(&self, extra: &[u8]) -> Result<Vec<u8>, String> {
        let mut w = Vec::with_capacity(48 << 20);
        w.extend_from_slice(SNAP_MAGIC);
        self.fw_tag.put(&mut w);
        // CPU: banked registers per mode, then the current mode's view.
        let e = &self.e;
        let cpsr = e.reg(uc::REG_CPSR);
        for mode in CPU_MODES {
            e.set_reg(uc::REG_CPSR, (cpsr & !0x1F) | mode);
            let first = if mode == 0x1F || mode == 0x11 { 8 } else { 13 };
            for i in first..13 {
                e.reg(uc::REG_R0 + i).put(&mut w);
            }
            e.reg(uc::REG_SP).put(&mut w);
            e.reg(uc::REG_LR).put(&mut w);
            if mode != 0x1F {
                e.reg(uc::REG_SPSR).put(&mut w);
            }
        }
        e.set_reg(uc::REG_CPSR, cpsr);
        cpsr.put(&mut w);
        for i in 0..8 {
            e.reg(uc::REG_R0 + i).put(&mut w);
        }
        e.reg(uc::REG_PC).put(&mut w);
        for (crn, crm, opc1, opc2) in CP15_STATE {
            e.cp15(crn, crm, opc1, opc2).put(&mut w);
        }
        // RAM: pages that differ from the machine as built (a snapshot loads into a fresh machine).
        let ram = self.ram_regions()?;
        ram.len().put(&mut w);
        for (begin, size) in ram {
            begin.put(&mut w);
            size.put(&mut w);
            let initial = self.initial_pages.iter().find(|p| p.0 == begin).map(|p| &p.1).ok_or("RAM changed since attach")?;
            let mut data = vec![0u8; size as usize];
            e.mem_read(begin, &mut data).map_err(|x| format!("read {begin:#x}: {x}"))?;
            let changed: Vec<usize> = data.chunks(PAGE).enumerate().filter(|(i, p)| page_hash(p) != initial[*i]).map(|(i, _)| i).collect();
            changed.len().put(&mut w);
            for i in changed {
                (i as u32).put(&mut w);
                w.extend_from_slice(&data[i * PAGE..((i + 1) * PAGE).min(data.len())]);
            }
        }
        self.put_state(&mut w);
        extra.len().put(&mut w);
        w.extend_from_slice(extra);
        Ok(w)
    }

    /// Apply a snapshot to a freshly built (and attached) machine from the same firmware:
    /// RAM pages not in the snapshot must still be as built.
    pub fn load_snapshot(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut r = Reader::new(data);
        if r.bytes(8)? != SNAP_MAGIC {
            return Err("not a skyemu Rust snapshot".into());
        }
        let mut tag = 0u64;
        tag.get(&mut r)?;
        // SKYEMU_SNAPSHOT_ANY_FIRMWARE=1: research option for images that differ only in data read
        // later from NAND (for example an RSC resource); RAM, including AMSS, comes from the snapshot.
        if tag != self.fw_tag && std::env::var_os("SKYEMU_SNAPSHOT_ANY_FIRMWARE").is_none() {
            return Err("snapshot was taken from another firmware image".into());
        }
        if self.now != 0 {
            return Err("a snapshot loads only into a machine that has not run yet".into());
        }
        let e = Engine::from_raw(self.e.raw);
        let word = |r: &mut Reader| -> Result<u32, String> {
            let mut v = 0u32;
            v.get(r)?;
            Ok(v)
        };
        let mut cpsr = 0xD3u32;
        for mode in CPU_MODES {
            e.set_reg(uc::REG_CPSR, (cpsr & !0x1F) | mode);
            let first = if mode == 0x1F || mode == 0x11 { 8 } else { 13 };
            for i in first..13 {
                e.set_reg(uc::REG_R0 + i, word(&mut r)?);
            }
            e.set_reg(uc::REG_SP, word(&mut r)?);
            e.set_reg(uc::REG_LR, word(&mut r)?);
            if mode != 0x1F {
                e.set_reg(uc::REG_SPSR, word(&mut r)?);
            }
        }
        cpsr = word(&mut r)?;
        e.set_reg(uc::REG_CPSR, cpsr);
        for i in 0..8 {
            e.set_reg(uc::REG_R0 + i, word(&mut r)?);
        }
        e.set_reg(uc::REG_PC, word(&mut r)?);
        let mut cp15 = Vec::new();
        for _ in CP15_STATE {
            cp15.push(word(&mut r)?);
        }
        let ram = self.ram_regions()?;
        let mut count = 0usize;
        count.get(&mut r)?;
        if count != ram.len() {
            return Err(format!("snapshot has {count} RAM regions, this machine {}", ram.len()));
        }
        for (begin, size) in ram {
            let (mut b, mut n) = (0u64, 0u64);
            b.get(&mut r)?;
            n.get(&mut r)?;
            if (b, n) != (begin, size) {
                return Err(format!("snapshot region {b:#x}+{n:#x} differs from {begin:#x}+{size:#x}"));
            }
            let mut pages = 0usize;
            pages.get(&mut r)?;
            for _ in 0..pages {
                let mut i = 0u32;
                i.get(&mut r)?;
                let at = i as u64 * PAGE as u64;
                if at >= size {
                    return Err(format!("snapshot page {i} outside region {begin:#x}"));
                }
                let data = r.bytes(PAGE.min((size - at) as usize))?;
                e.mem_write(begin + at, data).map_err(|x| format!("write {:#x}: {x}", begin + at))?;
            }
        }
        for ((crn, crm, opc1, opc2), value) in CP15_STATE.iter().zip(cp15) {
            e.set_cp15(*crn, *crm, *opc1, *opc2, value);
        }
        e.flush_caches().map_err(|x| x.to_string())?;
        self.get_state(&mut r)?;
        let mut n = 0usize;
        n.get(&mut r)?;
        let extra = r.bytes(n)?.to_vec();
        if !r.done() {
            return Err("snapshot has trailing data".into());
        }
        self.block_counts.clear();
        Ok(extra)
    }
}

// ------------------------------------------------------------------ C callbacks

extern "C" fn io_read(uc: *mut UcEngine, offset: u64, size: u32, user: *mut c_void) -> u64 {
    let cookie = unsafe { &*(user as *const Cookie) };
    let m = unsafe { &mut *cookie.machine };
    let pc = Engine::from_raw(uc).reg(uc::REG_PC);
    let (off, address) = (offset as u32, cookie.base + offset as u32);
    match m.read_device(cookie.dev, off, size, pc) {
        Ok(value) => {
            trace!(m, ("{} R {address:#010x} {size} {value:#x} {pc:#010x}\n", m.now));
            value as u64
        }
        Err(Unsupported(error)) => {
            trace!(m, ("{} R {address:#010x} {size} error {pc:#010x}\n", m.now));
            m.fail("unsupported_register", format!("read {address:#010x}/{size} at pc {pc:#010x}: {error}"));
            0
        }
    }
}

extern "C" fn io_write(uc: *mut UcEngine, offset: u64, size: u32, value: u64, user: *mut c_void) {
    let cookie = unsafe { &*(user as *const Cookie) };
    let m = unsafe { &mut *cookie.machine };
    let pc = Engine::from_raw(uc).reg(uc::REG_PC);
    let (off, address, value) = (offset as u32, cookie.base + offset as u32, value as u32);
    trace!(m, ("{} W {address:#010x} {size} {value:#x} {pc:#010x}\n", m.now));
    if let Err(Unsupported(error)) = m.write_device(cookie.dev, off, size, value, pc) {
        m.fail("unsupported_register", format!("write {address:#010x}/{size}={value:#x} at pc {pc:#010x}: {error}"));
    }
}

extern "C" fn on_block(_uc: *mut UcEngine, address: u64, size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    m.block(address as u32, size);
}

extern "C" fn on_point(_uc: *mut UcEngine, address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    m.point(address as u32);
}

extern "C" fn on_display(_uc: *mut UcEngine, address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    m.display_on = address as u32 == DISP_ON;
}

extern "C" fn on_assert(_uc: *mut UcEngine, _address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    let text = Mem(&m.e).read_virt(m.e.reg(uc::REG_R0), 120).ok().map(|raw| raw.iter().take_while(|b| **b != 0).map(|b| *b as char).collect::<String>());
    m.guest_assert = Some(text.unwrap_or_else(|| "?".into()));
}

extern "C" fn on_efs_open(_uc: *mut UcEngine, address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    if m.guest_call || m.efs_jobs.is_empty() || m.efs_due {
        return;
    }
    if Mem(&m.e).read_virt(address as u32, 4).ok().as_deref() != Some(&crate::efs::EFS_OPEN_BYTES[..]) {
        return;
    }
    m.efs_due = true;
    m.e.stop();
}

extern "C" fn on_rdm_issue_opens(_uc: *mut UcEngine, address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    if Mem(&m.e).read_virt(address as u32, 4).ok().as_deref() != Some(&RDM_ISSUE_OPENS_BYTES[..]) {
        return;
    }
    let Ok(map) = Mem(&m.e).read_virt(RDM_DEVICE_MAP, 7) else { return };
    let Ok(p) = armv5::translate(&m.e, RDM_DEVICE_MAP) else { return };
    // Only the fresh map (UART1 -> DIAG, USB DIAG free) is changed; a map from EFS stays.
    if map[1] == 0 && map[6] == 0xFF {
        let _ = m.e.mem_write(p as u64 + 1, &[3]);
        let _ = m.e.mem_write(p as u64 + 6, &[0]);
    }
}

extern "C" fn on_local_time_zone(_uc: *mut UcEngine, address: u64, _size: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    if Mem(&m.e).read_virt(address as u32, 4).ok().as_deref() != Some(&LOCAL_TIME_ZONE_BYTES[..]) {
        return;
    }
    let sp = m.e.reg(uc::REG_SP);
    let Ok(raw) = Mem(&m.e).read_virt(sp, 8) else { return };
    let (user_set, zone) = (u32::from_le_bytes(raw[0..4].try_into().unwrap()), u32::from_le_bytes(raw[4..8].try_into().unwrap()));
    if user_set == 0 && zone == 0 {
        if let Ok(p) = armv5::translate(&m.e, sp + 4) {
            let _ = m.e.mem_write(p as u64, &KOREA_TIME_ZONE.to_le_bytes());
        }
    }
}

extern "C" fn on_sync(_uc: *mut UcEngine, _address: u64, _size: u32, _user: *mut c_void) {}

extern "C" fn on_interrupt(_uc: *mut UcEngine, number: u32, user: *mut c_void) {
    let m = unsafe { &mut *(user as *mut Machine) };
    m.interrupt(number);
}

extern "C" fn on_invalid(uc: *mut UcEngine, access: i32, address: u64, size: i32, value: i64, user: *mut c_void) -> bool {
    let m = unsafe { &mut *(user as *mut Machine) };
    let pc = Engine::from_raw(uc).reg(uc::REG_PC);
    m.stop = "unmapped_memory".into();
    m.stop_detail = Some(format!("access {access} address {address:#x} size {size} value {value:#x} pc {pc:#x}"));
    false
}

crate::snap_enum!(Phase { Waiting, Down, Up });
crate::snap_struct!(InputState { phase, released_at, irq_entries, level, levels });
crate::snap_struct!(TouchPress { at, release, x, y, z1, z2, path });
crate::snap_struct!(KeyPress { at, release, key });
crate::snap_struct!(PowerPress { at, release });
crate::snap_struct!(CoverSwitch { at, level });
