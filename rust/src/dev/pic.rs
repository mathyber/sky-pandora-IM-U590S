//! Interrupt controller and GPIO windows: EarlyInterruptRegisters (0x80000000), the secondary
//! PIC (0x84000000) and secondary GPIO (0x84004000) of devices.py, ui-fastpath values built in.
use super::clock::{ClockBoot, ClockInversion, Mclk, MiscClock, Pll};
use super::dsp::Latch;
use super::extco::AdieControl;
use super::i2c::{I2cBus, I2cMaster, I2cTrace};
use super::nandctl::{NandSelect, NandStatus};
use super::sbi::SsbiChannels;
use super::video::{Mddi, Mdp};
use super::{GuestMem, Map, R};
use crate::bail;

pub fn pic_source_location(source: u32) -> (usize, u32) {
    if source <= 24 { (0, source) } else { (1, source - 25) }
}

#[derive(Default)]
pub struct SinglePending {
    pub pending: Option<u32>,
    pub active: Option<u32>,
    acknowledged: bool,
    requests: u64,
    completion_reads: u64,
}
impl SinglePending {
    pub fn request(&mut self, source: u32) -> R<()> {
        if self.pending.is_some() || self.active.is_some() {
            bail!("PIC already has a pending or active source");
        }
        self.pending = Some(source);
        self.requests += 1;
        Ok(())
    }
    pub fn asserted(&self, enable: &[u32; 2]) -> bool {
        match self.pending {
            Some(s) => {
                let (bank, bit) = pic_source_location(s);
                enable[bank] & (1 << bit) != 0
            }
            None => false,
        }
    }
    fn read_source(&mut self, size: u32, enable: &[u32; 2]) -> R<u32> {
        if size != 4 || self.active.is_some() || !self.asserted(enable) {
            bail!("Unknown PIC source; no enabled single pending request");
        }
        self.active = self.pending;
        self.acknowledged = false;
        Ok(self.active.unwrap())
    }
    fn acknowledge(&mut self, bank: usize, mask: u32) {
        if let Some(a) = self.active {
            let (b, bit) = pic_source_location(a);
            if bank == b && mask & (1 << bit) != 0 {
                self.pending = None;
                self.acknowledged = true;
            }
        }
    }
    fn drained_requests(&self) -> u64 {
        self.requests - if self.pending.is_some() { 1 } else { 0 }
    }
    fn read_diagnostic_word(&mut self, size: u32) -> R<u32> {
        if size != 4 || self.requests == 0 || (self.active.is_none() && self.completion_reads < self.drained_requests()) {
            bail!("Unknown PIC diagnostic word without an active or drained known request");
        }
        Ok(0)
    }
    fn read_empty_stack(&mut self, size: u32) -> R<u32> {
        if size != 4 || self.requests == 0 || self.active.is_some() || self.completion_reads != self.drained_requests() {
            bail!("PIC stack is not a known drained single-source stack");
        }
        Ok(0)
    }
    fn read_next_pending(&mut self, size: u32) -> R<u32> {
        if size != 4 || self.active.is_none() || !self.acknowledged {
            bail!("Unknown PIC next-pending read without acknowledged source");
        }
        self.active = None;
        self.acknowledged = false;
        self.completion_reads += 1;
        Ok(0x3F)
    }
}

/// Configuration latches plus acknowledgement requests (PICGroupRegisters).
struct PicGroups {
    config: &'static [u32],
    ack: &'static [u32],
    values: Map,
}
impl PicGroups {
    fn owns(&self, off: u32) -> bool {
        self.config.contains(&off) || self.ack.contains(&off)
    }
    fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown PIC group read {off:#x}/{size}"),
        }
    }
    fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !self.owns(off) {
            bail!("Unknown PIC group write");
        }
        if !self.ack.contains(&off) {
            self.values.insert(off, value);
        }
        Ok(())
    }
}

/// Trigger configuration words (PICTriggerRegisters), initial 0.
struct PicTrigger {
    offsets: &'static [u32],
    values: Map,
}
impl PicTrigger {
    fn new(offsets: &'static [u32]) -> Self {
        PicTrigger { offsets, values: offsets.iter().map(|o| (*o, 0)).collect() }
    }
    fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown PIC trigger initial word {off:#x}/{size}"),
        }
    }
    fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !self.offsets.contains(&off) {
            bail!("Unknown PIC trigger write");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// GPIO interrupt configuration words with the optional pending-status model.
pub struct GpioInterrupt {
    config: &'static [u32],
    commands: &'static [u32],
    /// (status, clear, enable) per group.
    groups: &'static [(u32, u32, u32)],
    pub values: Map,
    /// Latched bits per group status word, only with enable_pending().
    pub pending: Option<Map>,
}
impl GpioInterrupt {
    fn primary() -> Self {
        GpioInterrupt {
            config: &[0x5C8, 0x5CC, 0x5D8, 0x5A0, 0x5A4, 0x5B0, 0x5B4, 0x5B8, 0x5C4],
            commands: &[0x58C, 0x590, 0x59C],
            groups: &[(0x5DC, 0x58C, 0x5A0), (0x5E0, 0x590, 0x5A4), (0x5EC, 0x59C, 0x5B0)],
            values: Map::new(),
            pending: None,
        }
    }
    fn secondary() -> Self {
        GpioInterrupt {
            config: &[0x5D0, 0x5D4, 0x5A8, 0x5AC, 0x5BC, 0x5C0],
            commands: &[0x594, 0x598],
            groups: &[(0x5E4, 0x594, 0x5A8), (0x5E8, 0x598, 0x5AC)],
            values: Map::new(),
            pending: None,
        }
    }
    pub fn enable_pending(&mut self) {
        if self.pending.is_none() {
            self.pending = Some(self.groups.iter().map(|g| (g.0, 0)).collect());
        }
    }
    pub fn owns(&self, off: u32) -> bool {
        self.config.contains(&off) || self.commands.contains(&off) || self.pending.is_some() && self.groups.iter().any(|g| g.0 == off)
    }
    pub fn raise_pending(&mut self, status: u32, bits: u32) {
        if let Some(p) = self.pending.as_mut() {
            *p.get_mut(&status).unwrap() |= bits;
        }
    }
    pub fn pending_bits(&self, status: u32) -> u32 {
        self.pending.as_ref().and_then(|p| p.get(&status).copied()).unwrap_or(0)
    }
    pub fn irq_pending(&self) -> bool {
        match &self.pending {
            Some(p) => self.groups.iter().any(|(s, _, e)| p[s] & self.values.get(e).copied().unwrap_or(0) != 0),
            None => false,
        }
    }
    fn read(&mut self, off: u32, size: u32) -> R<u32> {
        if size == 4 {
            if let Some(v) = self.pending.as_ref().and_then(|p| p.get(&off)) {
                return Ok(*v);
            }
        }
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown GPIO interrupt read {off:#x}/{size}"),
        }
    }
    fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !self.owns(off) {
            bail!("Unknown GPIO interrupt write");
        }
        if self.pending.as_ref().map_or(false, |p| p.contains_key(&off)) {
            bail!("GPIO interrupt status write {off:#x}");
        }
        if self.commands.contains(&off) {
            if let Some(p) = self.pending.as_mut() {
                for (status, clear, _) in self.groups {
                    if *clear == off {
                        *p.get_mut(status).unwrap() &= !value;
                    }
                }
            }
        } else {
            self.values.insert(off, value);
        }
        Ok(())
    }
}

/// GPIOConfigPort: TLMM index/config pair.
#[derive(Default)]
struct GpioConfig {
    selected: Option<u32>,
}
impl GpioConfig {
    fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 {
            bail!("GPIO config requires 32-bit writes");
        }
        if off == 0 && value < 108 {
            self.selected = Some(value);
        } else if off == 4 && self.selected.is_some() && value <= 0x3F {
        } else {
            bail!("Unsupported GPIO config write {off:#x}/{value:#x}");
        }
        Ok(())
    }
}

#[derive(Default, Clone, Copy)]
pub struct IrqReadFlags {
    pub discarded_adie: bool,
    pub empty_pic_stack: bool,
    pub flash_type_read: bool,
}

pub const CLOCK_PARAMETER_OFFSETS: [u32; 29] = [
    0x10, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xBC, 0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC, 0xE0,
    0xEC, 0xF0, 0xF4, 0xF8, 0xFC, 0x100, 0x114, 0x144, 0x148, 0x14C, 0x150, 0x228,
];

pub struct EarlyIrq {
    config: Map,
    pub enable: [u32; 2],
    pub single_pending: SinglePending,
    gpio: GpioConfig,
    gpio_latches: Map,
    /// gpio_input_bits banks 0, 1?, 4, 5 of the primary window.
    gpio_input_bits: Map,
    pub led_trace: I2cTrace,
    pub mdp: Mdp,
    pub i2c_master: I2cMaster,
    pub i2c: I2cBus,
    pub nand_status: NandStatus,
    nand_select: NandSelect,
    gpio_drive: Map,
    misc_clock: MiscClock,
    clock_latches: Map,
    clock_boot: ClockBoot,
    pll: Pll,
    mclk: Mclk,
    clock_inversion: ClockInversion,
    pub mddi: Mddi,
    adie: AdieControl,
    clock_reset: Latch,
    clock_reset_c: Latch,
    pic_control: u32,
    pic_trigger: PicTrigger,
    pic_groups: PicGroups,
    pub gpio_interrupt: GpioInterrupt,
    /// clk_regime_uP_sleep halt pulse, consumed by the halt skip.
    pub halt_request: bool,
}

/// External memory card detect: GPIO bank 4 bit 25, low = card in (sys_hs_SenseExtMem reads
/// 0x8000093C and treats the bit set as an empty slot; the reference profile has it set).
pub const MEMORY_CARD_DETECT_BIT: u32 = 1 << 25;

impl EarlyIrq {
    /// Memory card slot state at power-on (no hot swap: the slot is under the battery).
    pub fn set_memory_card_detect(&mut self, inserted: bool) {
        let bits = self.gpio_input_bits.entry(4).or_insert(0);
        if inserted { *bits &= !MEMORY_CARD_DETECT_BIT } else { *bits |= MEMORY_CARD_DETECT_BIT }
    }
}

fn gpio_in_bank(off: u32) -> Option<u32> {
    match off {
        0x934 => Some(0),
        0x938 => Some(1),
        0x93C => Some(4),
        0x940 => Some(5),
        _ => None,
    }
}

impl EarlyIrq {
    pub const BASE: u32 = 0x8000_0000;
    pub fn new() -> Self {
        let mut gpio_drive = Map::new();
        for i in 0..14 {
            gpio_drive.insert(0xAAC + 4 * i, 0);
        }
        EarlyIrq {
            config: Map::new(),
            enable: [0, 0],
            single_pending: SinglePending::default(),
            gpio: GpioConfig::default(),
            gpio_latches: Map::new(),
            gpio_input_bits: [(5, 0), (0, 4), (4, 1 << 25)].into_iter().collect(),
            led_trace: I2cTrace::default(),
            mdp: Mdp::new(),
            i2c_master: I2cMaster::default(),
            i2c: I2cBus::new(),
            nand_status: NandStatus::default(),
            nand_select: NandSelect { value: 2 },
            gpio_drive,
            misc_clock: MiscClock { value: 0x1FF },
            clock_latches: Map::new(),
            clock_boot: ClockBoot::new(),
            pll: Pll::new(),
            mclk: Mclk::new(),
            clock_inversion: ClockInversion::new(),
            mddi: Mddi::new(),
            adie: AdieControl::new(),
            clock_reset: Latch { value: 0 },
            clock_reset_c: Latch { value: 0 },
            pic_control: 0,
            pic_trigger: PicTrigger::new(&[0x460, 0x464, 0x468, 0x470]),
            pic_groups: PicGroups {
                config: &[0x454, 0x440, 0x450, 0x444, 0x44C, 0x448, 0x438, 0x43C, 0x458, 0x45C],
                ack: &[0x424, 0x410, 0x420, 0x414, 0x41C, 0x418, 0x408, 0x40C],
                values: Map::new(),
            },
            gpio_interrupt: GpioInterrupt::primary(),
            halt_request: false,
        }
    }

    pub fn write(&mut self, off: u32, size: u32, value: u32, now: u64, mem: &mut dyn GuestMem) -> R<()> {
        if (0xE00..0xF00).contains(&off) {
            return self.mdp.write(off, size, value);
        }
        if off == 0x380 {
            return self.nand_select.write(size, value, &mut self.nand_status);
        }
        if size != 4 || off % 4 != 0 {
            bail!("Unsupported interrupt write {off:#x}/{size}");
        }
        if (0x800..0x900).contains(&off) {
            return self.mddi.write(off, size, value, now, mem);
        }
        if off == 0xA44 {
            self.i2c_master.write(size, value)?;
            return self.i2c.on_write(value);
        }
        if off == 0xA48 {
            return Ok(());
        }
        if off == 8 {
            return self.clock_reset.write(size, value);
        }
        if off == 0xC {
            return self.clock_reset_c.write(size, value);
        }
        if off == 0xA04 || off == 0xA34 {
            return self.adie.write(off, size, value);
        }
        if self.gpio_interrupt.owns(off) {
            return self.gpio_interrupt.write(off, size, value);
        }
        if self.pic_groups.owns(off) {
            if off == 0x414 {
                self.nand_status.pending &= !value;
            }
            return self.pic_groups.write(off, size, value);
        }
        if self.pic_trigger.offsets.contains(&off) {
            return self.pic_trigger.write(off, size, value);
        }
        if off == 0x46C {
            if value > 7 {
                bail!("Unknown PIC control write");
            }
            self.pic_control = value;
            return Ok(());
        }
        if off == 0x260 {
            return Ok(()); // write-only AMSS RAM-shadow store
        }
        if off == 0x124 || off == 0x128 {
            self.clock_inversion.write(off, size, value)
        } else if Mclk::OFFSETS.contains(&off) {
            self.mclk.write(off, size, value)
        } else if off == 0x204 && value <= 1 {
            if value != 0 {
                self.halt_request = true;
            }
            Ok(())
        } else if off == 0x220 && value > 0 {
            Ok(())
        } else if Pll::owns(off) {
            self.pll.write(off, size, value)
        } else if off == 0 || off == 4 || off == 0x158 {
            self.clock_boot.write(off, size, value)
        } else if CLOCK_PARAMETER_OFFSETS.contains(&off) {
            self.clock_latches.insert(off, value);
            Ok(())
        } else if off == 0x14 {
            self.misc_clock.write(size, value)
        } else if self.gpio_drive.contains_key(&off) {
            let mask = if off < 0xAAC + 4 * 13 { 0x7777_7777 } else { 0x7777 };
            if value & !mask != 0 {
                bail!("Unsupported GPIO drive write {off:#x}/{value:#x}");
            }
            self.gpio_drive.insert(off, value);
            Ok(())
        } else if (0x900..=0x91C).contains(&off) {
            self.gpio_latches.insert(off, value);
            if (off == 0x90C || off == 0x91C) && self.gpio_latches.contains_key(&0x90C) && self.gpio_latches.contains_key(&0x91C) {
                let enable = self.gpio_latches[&0x91C];
                let levels = (self.gpio_latches[&0x90C] & enable) | (self.gpio_input_bits[&5] & !enable);
                self.led_trace.observe(levels & 0x80 != 0, levels & 0x100 != 0);
            }
            Ok(())
        } else if off == 0x920 || off == 0x924 {
            self.gpio.write(off - 0x920, size, value)
        } else if off == 0xB34 && value == 2 {
            Ok(())
        } else if (0x4B0..=0x578).contains(&off) && value <= 7 {
            self.config.insert(off, value);
            Ok(())
        } else if off == 0x430 || off == 0x434 {
            self.enable[((off - 0x430) / 4) as usize] = value;
            Ok(())
        } else if off == 0x400 || off == 0x404 {
            self.single_pending.acknowledge(((off - 0x400) / 4) as usize, value);
            Ok(())
        } else {
            bail!("Unknown interrupt write {off:#x}")
        }
    }

    pub fn read(&mut self, off: u32, size: u32, f: IrqReadFlags, ssbi: &mut SsbiChannels) -> R<u32> {
        if (off, size) == (0x274, 4) && f.flash_type_read {
            return Ok(1);
        }
        if (0xE00..0xF00).contains(&off) {
            return self.mdp.read(off, size);
        }
        if off == 0x4A8 && f.empty_pic_stack {
            return self.single_pending.read_empty_stack(size);
        }
        if off == 0x4A4 || off == 0x4A8 {
            return self.single_pending.read_diagnostic_word(size);
        }
        if off == 0x49C {
            return self.single_pending.read_source(size, &self.enable);
        }
        if off == 0x4A0 {
            return self.single_pending.read_next_pending(size);
        }
        if off == 8 {
            return self.clock_reset.read(size);
        }
        if off == 0xC {
            return self.clock_reset_c.read(size);
        }
        if (0x800..0x900).contains(&off) {
            return self.mddi.read(off, size);
        }
        match (off, size) {
            (0xA4C, 4) => return Ok(self.i2c.status_bits()),
            (0xA50, 4) => return self.i2c.read_data(),
            (0xA40, 4) => return Ok(0x101C_00E1),
            (0x494, 4) => return ssbi.completion_status(),
            _ => {}
        }
        if self.gpio_interrupt.owns(off) {
            return self.gpio_interrupt.read(off, size);
        }
        if self.pic_groups.owns(off) {
            return self.pic_groups.read(off, size);
        }
        if off == 0x488 {
            if size != 4 {
                bail!("Unsupported NAND status read size {size}");
            }
            return Ok(self.nand_status.pending);
        }
        if off == 0x380 {
            return self.nand_select.read(size);
        }
        if self.pic_trigger.offsets.contains(&off) {
            return self.pic_trigger.read(off, size);
        }
        if off == 0x46C {
            if size != 4 {
                bail!("Unknown PIC control initial value");
            }
            return Ok(self.pic_control);
        }
        if off == 0xA04 || off == 0xA34 {
            return self.adie.read(off, size, f.discarded_adie);
        }
        if (off, size) == (0xA00, 4) {
            return Ok(0);
        }
        if off == 0x124 || off == 0x128 {
            return self.clock_inversion.read(off, size);
        }
        if Mclk::OFFSETS.contains(&off) {
            return self.mclk.read(off, size);
        }
        if Pll::owns(off) {
            return self.pll.read(off, size);
        }
        if off == 0 || off == 4 || off == 0x158 {
            return self.clock_boot.read(off, size);
        }
        if size == 4 {
            if let Some(v) = self.clock_latches.get(&off) {
                return Ok(*v);
            }
        }
        if off == 0x14 {
            return self.misc_clock.read(size);
        }
        if let Some(v) = self.gpio_drive.get(&off) {
            if size != 4 {
                bail!("Unknown GPIO drive initial value {off:#x}/{size}");
            }
            return Ok(*v);
        }
        if size == 4 {
            if let Some(v) = self.gpio_latches.get(&off) {
                return Ok(*v);
            }
        }
        if size == 4 {
            if let Some(bank) = gpio_in_bank(off) {
                let index = (off - 0x934) / 4;
                let (out, oe) = (0x900 + 4 * index, 0x910 + 4 * index);
                let Some(bits) = self.gpio_input_bits.get(&bank).copied() else {
                    bail!("Unknown GPIO bank {bank} input {off:#x}");
                };
                let (Some(o), Some(e)) = (self.gpio_latches.get(&out), self.gpio_latches.get(&oe)) else {
                    bail!("GPIO bank {bank} input read before OUT/OE were written");
                };
                return Ok((o & e) | (bits & !e));
            }
        }
        if size == 4 && (off == 0x430 || off == 0x434) {
            return Ok(self.enable[((off - 0x430) / 4) as usize]);
        }
        if (off, size) == (0x474, 4) {
            return Ok(match self.single_pending.pending {
                None => 0,
                Some(s) => {
                    let (bank, bit) = pic_source_location(s);
                    if bank == 0 { 1 << bit } else { 0 }
                }
            });
        }
        bail!("Unknown interrupt read {off:#x}/{size}")
    }
}

/// SecondaryPICRegisters (0x84000000) with the side-key matrix on bank 6.
impl EarlyIrq {
    /// Last written PIC group configuration word (0 when never written).
    pub fn group_word(&self, off: u32) -> u32 {
        self.pic_groups.values.get(&off).copied().unwrap_or(0)
    }
}

pub struct SecondaryPic {
    trigger: PicTrigger,
    groups: PicGroups,
    pub gpio_interrupt: GpioInterrupt,
    pub gpio_bank6_input: u32,
    /// (row bit, column bit) of a held side key.
    pub key_down: Option<(u32, u32)>,
}
impl SecondaryPic {
    pub const BASE: u32 = 0x8400_0000;
    pub fn new() -> Self {
        SecondaryPic {
            trigger: PicTrigger::new(&[0x5F4, 0x580, 0x57C]),
            groups: PicGroups { config: &[0x5F0, 0x578], ack: &[0x5EC, 0x574], values: Map::new() },
            gpio_interrupt: GpioInterrupt::secondary(),
            gpio_bank6_input: 3,
            key_down: None,
        }
    }
    /// Bank 6 IN: a pressed key pulls its row low while its column is an output driving 0.
    pub fn bank6_value(&self, column_latches: &Map) -> u32 {
        let mut value = self.gpio_bank6_input;
        if let Some((row, column)) = self.key_down {
            if column_latches.get(&0x400).copied().unwrap_or(0) & column != 0
                && column_latches.get(&0x408).copied().unwrap_or(0xFFFF_FFFF) & column == 0
            {
                value &= !row;
            }
        }
        value
    }
    pub fn read(&mut self, off: u32, size: u32, column_latches: &Map) -> R<u32> {
        if off == 0x588 && size == 4 {
            return Ok(self.bank6_value(column_latches));
        }
        if self.gpio_interrupt.owns(off) {
            return self.gpio_interrupt.read(off, size);
        }
        if self.groups.owns(off) {
            return self.groups.read(off, size);
        }
        self.trigger.read(off, size)
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if self.gpio_interrupt.owns(off) {
            return self.gpio_interrupt.write(off, size, value);
        }
        if self.groups.owns(off) {
            return self.groups.write(off, size, value);
        }
        self.trigger.write(off, size, value)
    }
}

/// SecondaryGPIORegisters (0x84004000): banks 2/3 (OUT, IN, OE) and the second TLMM config pair.
pub struct SecondaryGpio {
    gpio: GpioConfig,
    pub latches: Map,
    /// Input bits of banks 2 and 3 (index 0 = bank 2).
    pub input_bits: [u32; 2],
}
impl SecondaryGpio {
    pub const BASE: u32 = 0x8400_4000;
    pub fn new() -> Self {
        SecondaryGpio { gpio: GpioConfig::default(), latches: Map::new(), input_bits: [0, 0x400] }
    }
    fn bank(off: u32) -> Option<(usize, u32, u32)> {
        match off {
            0x440 => Some((0, 0x408, 0x400)),
            0x444 => Some((1, 0x40C, 0x404)),
            _ => None,
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size == 4 && [0x400, 0x404, 0x408, 0x40C].contains(&off) {
            self.latches.insert(off, value);
            return Ok(());
        }
        if off != 0x430 && off != 0x434 {
            bail!("Unknown secondary GPIO write {off:#x}");
        }
        self.gpio.write(off - 0x430, size, value)
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        if size == 4 {
            if let Some(v) = self.latches.get(&off) {
                return Ok(*v);
            }
            if let Some((i, out, oe)) = Self::bank(off) {
                let (Some(o), Some(e)) = (self.latches.get(&out), self.latches.get(&oe)) else {
                    bail!("Secondary GPIO IN {off:#x} before OUT/OE latches were written");
                };
                return Ok((o & e) | (self.input_bits[i] & !e));
            }
        }
        bail!("Unknown secondary GPIO read {off:#x}/{size}")
    }
}

crate::snap_struct!(SinglePending { pending, active, acknowledged, requests, completion_reads });
crate::snap_struct!(PicGroups { values; skip config, ack });
crate::snap_struct!(PicTrigger { values; skip offsets });
crate::snap_struct!(GpioInterrupt { values, pending; skip config, commands, groups });
crate::snap_struct!(GpioConfig { selected });
crate::snap_struct!(EarlyIrq { config, enable, single_pending, gpio, gpio_latches, gpio_input_bits, led_trace, mdp, i2c_master,
                               i2c, nand_status, nand_select, gpio_drive, misc_clock, clock_latches, clock_boot, pll, mclk,
                               clock_inversion, mddi, adie, clock_reset, clock_reset_c, pic_control, pic_trigger, pic_groups,
                               gpio_interrupt, halt_request });
crate::snap_struct!(SecondaryPic { trigger, groups, gpio_interrupt, gpio_bank6_input, key_down });
crate::snap_struct!(SecondaryGpio { gpio, latches, input_bits });
