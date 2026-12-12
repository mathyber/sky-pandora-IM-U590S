//! SBI byte-register slaves (PMIC, ADIE, BBRX, RTR6285), SSBI channels and the slow counter
//! window 0x80005000 with its MAO and timer-compare words (devices.py lines 3888-4328).
use super::{Map, R};
use crate::bail;

pub struct ByteRegs {
    pub name: &'static str,
    pub values: Map,
    /// Power key model (PMIC only, enable_power_key).
    pub pwr_model: bool,
    pub pwr_down: bool,
    pub pwr_pending: u32,
    /// Host-time RTC (PMIC only, off in exact mode): seconds counter = offset + guest seconds.
    /// None keeps the reference model (registers 0x26..0x29 read as stored, 0 after reset).
    pub rtc_offset: Option<u32>,
    /// Guest seconds at the current access (set by the slow counter before each SSBI access).
    pub rtc_seconds: u32,
}
/// PMIC RTC seconds counter, most significant byte first (pm_hal_rtc_read_from_shadow_into).
const RTC_FIRST: u32 = 0x26;
const RTC_LAST: u32 = 0x29;
const PWR_MASTER: u32 = 0x30;
const PWR_STATUS: u32 = 0x33;
const PWR_MASK: u32 = 0x3A;
const PWR_RT: u32 = 0x41;

impl ByteRegs {
    pub fn new(name: &'static str, initial: &[(u32, u32)], fill: Option<u32>) -> Self {
        let mut values = Map::new();
        if let Some(f) = fill {
            for a in 0..0x100 {
                values.insert(a, f);
            }
        }
        for (a, v) in initial {
            values.insert(*a, *v);
        }
        ByteRegs { name, values, pwr_model: false, pwr_down: false, pwr_pending: 0, rtc_offset: None, rtc_seconds: 0 }
    }
    pub fn power_key(&mut self, pressed: bool) {
        if self.pwr_down != pressed {
            self.pwr_down = pressed;
            self.pwr_pending |= if pressed { 0x08 } else { 0x04 };
        }
    }
    pub fn irq_asserted(&self) -> bool {
        self.pwr_model && self.pwr_pending & !self.values.get(&PWR_MASK).copied().unwrap_or(0xFF) != 0
    }
    fn rtc_value(&self) -> Option<u32> {
        self.rtc_offset.map(|o| o.wrapping_add(self.rtc_seconds))
    }
    fn modeled_value(&self, a: u32) -> u32 {
        let v = self.values[&a];
        if let (Some(t), RTC_FIRST..=RTC_LAST) = (self.rtc_value(), a) {
            return (t >> (8 * (RTC_LAST - a))) & 0xFF;
        }
        if !self.pwr_model {
            return v;
        }
        match a {
            PWR_STATUS => self.pwr_pending,
            PWR_MASTER => (v & !0x08) | if self.irq_asserted() { 0x08 } else { 0 },
            PWR_RT => (v & !0x08) | if self.pwr_down { 0x08 } else { 0 },
            _ => v,
        }
    }
    pub fn read(&mut self, slave: u32, a: u32) -> R<u32> {
        if !self.values.contains_key(&a) {
            bail!("Unknown {} register {a:#04x} (slave {slave:#x})", self.name);
        }
        Ok(self.modeled_value(a))
    }
    pub fn write(&mut self, _slave: u32, a: u32, value: u32) {
        if let (Some(t), RTC_FIRST..=RTC_LAST) = (self.rtc_value(), a) {
            // Setting the clock from the phone: replace that byte of the running counter.
            let shift = 8 * (RTC_LAST - a);
            let t = (t & !(0xFF << shift)) | ((value & 0xFF) << shift);
            self.rtc_offset = Some(t.wrapping_sub(self.rtc_seconds));
        }
        if self.pwr_model && a == PWR_STATUS {
            self.pwr_pending &= !value;
        }
        self.values.insert(a, value);
    }
}

pub struct Adie {
    pub regs: ByteRegs,
    pub adc_codes: [Option<u32>; 16],
}
impl Adie {
    pub fn read(&mut self, slave: u32, a: u32, pmic: &ByteRegs) -> R<u32> {
        if a != 0x54 && a != 0x53 {
            return self.regs.read(slave, a);
        }
        if self.regs.values.get(&0x4F).copied().unwrap_or(0xFF) & 0xC != 0 {
            bail!("ADIE ADC read outside the 8-bit mode (0x4F bits 2-3)");
        }
        let mux = pmic.values.get(&0x1D).copied();
        let code = mux.and_then(|m| self.adc_codes[(m >> 4) as usize & 15]);
        let code = match code {
            Some(c) => c,
            None => bail!("ADIE ADC code for AMUX channel {:?} not given", mux.map(|m| m >> 4)),
        };
        Ok(if a == 0x54 { 0x01 } else { code })
    }
}

pub struct SsbiChannels {
    pub pmic: ByteRegs,
    pub adie: Adie,
    control: Map,
    done_pending: bool,
    read_data: Option<u32>,
}
impl SsbiChannels {
    pub fn owns(off: u32) -> bool {
        matches!(off & 0xFF, 0 | 4 | 8 | 0x10 | 0x14) && off >> 8 < 3
    }
    /// Low nibble of 0x80000494 polled by 0x00FC2132; 0xF is a representative.
    pub fn completion_status(&mut self) -> R<u32> {
        if !self.done_pending {
            bail!("SBI completion status without a pending command");
        }
        self.done_pending = false;
        Ok(0xF)
    }
    pub fn read(&mut self, off: u32, size: u32, discarded: bool, busy_poll: bool) -> R<u32> {
        if off & 0xFF == 0x10 && !busy_poll && !discarded {
            if size != 4 || self.read_data.is_none() || self.done_pending {
                bail!("SBI read data {off:#x} without completed read command");
            }
            return Ok(self.read_data.take().unwrap());
        }
        if busy_poll {
            if size != 4 || off & 0xFF != 0x14 {
                bail!("Unknown SSBI busy read {off:#x}");
            }
            return Ok(0);
        }
        if size == 4 && off & 0xFF == 0 {
            match (self.control.get(&off), discarded) {
                (Some(v), false) => return Ok(*v),
                (None, true) => return Ok(0),
                _ => {}
            }
        }
        bail!("Unknown SSBI channel read {off:#x}/{size}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if off & 0xFF == 8 {
            return self.command(off, size, value);
        }
        if size == 4 && off & 0xFF == 4 && value == 1 {
        } else if size == 4 && off & 0xFF == 0 && value <= 0x1FFFF {
            self.control.insert(off, value);
        } else {
            bail!("Unknown SSBI channel write {off:#x}={value:#x}");
        }
        Ok(())
    }
    fn command(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        let ctl = self.control.get(&(off & !0xFF)).copied();
        let channel = off >> 8;
        if size != 4 || channel > 1 || ctl.is_none() || self.done_pending || value & !0x01FF_00FF != 0
            || (value & 0x0100_0000 != 0 && value & 0xFF != 0)
        {
            bail!("Unsupported SBI command {off:#x}={value:#x}");
        }
        let slave = (ctl.unwrap() >> 8) & 0x3F;
        let address = (value >> 16) & 0xFF;
        if value & 0x0100_0000 != 0 {
            self.read_data = Some(if channel == 0 { self.pmic.read(slave, address)? } else { self.adie.read(slave, address, &self.pmic)? });
        } else {
            if channel == 0 {
                self.pmic.write(slave, address, value & 0xFF);
            } else {
                self.adie.regs.write(slave, address, value & 0xFF);
            }
            self.read_data = None;
        }
        self.done_pending = true;
        Ok(())
    }
}

pub struct TimerCompare {
    pub value: u32,
    last_write_counter: u32,
    status_pending: bool,
    pub armed: bool,
}
impl TimerCompare {
    pub fn due(&self, counter: u32) -> bool {
        self.armed && counter.wrapping_sub(self.last_write_counter) >= self.value.wrapping_sub(self.last_write_counter)
    }
    pub fn ticks_until_due(&self, counter: u32) -> Option<u64> {
        if !self.armed {
            return None;
        }
        let target = self.value.wrapping_sub(self.last_write_counter) as i64;
        let elapsed = counter.wrapping_sub(self.last_write_counter) as i64;
        Some((target - elapsed).max(0) as u64)
    }
    pub fn expire(&mut self) {
        self.armed = false;
    }
}

pub struct SlowCounter {
    pub instructions_per_tick: u64,
    mao: Map,
    mao_registers: Map,
    pub timer: TimerCompare,
    pub ssbi: SsbiChannels,
}
impl SlowCounter {
    pub const BASE: u32 = 0x8000_5000;
    pub fn new() -> Self {
        let mut adie = Adie { regs: ByteRegs::new("ADIE", &[], None), adc_codes: [None; 16] };
        adie.regs.values.insert(0, 0); // adie_registers {0: 0}
        for (c, v) in [(1, 0x9B), (8, 0xFF), (9, 0xFF), (15, 0x30)] {
            adie.adc_codes[c] = Some(v);
        }
        SlowCounter {
            instructions_per_tick: 4096, // counter_scale (set_scale at instruction 0: no base)
            mao: [(0x328, 0), (0x32C, 0)].into_iter().collect(),
            mao_registers: Map::new(),
            timer: TimerCompare { value: 0, last_write_counter: 0, status_pending: false, armed: false },
            ssbi: SsbiChannels { pmic: ByteRegs::new("PMIC", &[(0x02, 0x30)], Some(0)), adie, control: Map::new(), done_pending: false, read_data: None },
        }
    }
    pub fn ticks(&self, now: u64) -> u32 {
        (now / self.instructions_per_tick) as u32
    }
    pub fn instructions_until_tick(&self, now: u64, ticks: u64) -> u64 {
        if ticks == 0 {
            return 0;
        }
        ticks * self.instructions_per_tick - now % self.instructions_per_tick
    }
    /// Guest seconds for the host-time RTC: slow-clock ticks at 32768 Hz.
    fn sync_rtc(&mut self, now: u64) {
        self.ssbi.pmic.rtc_seconds = (now / self.instructions_per_tick / 32768) as u32;
    }
    pub fn read(&mut self, off: u32, size: u32, now: u64, discarded_channel: bool, busy_poll: bool) -> R<u32> {
        if SsbiChannels::owns(off) || discarded_channel || busy_poll {
            self.sync_rtc(now);
            return self.ssbi.read(off, size, discarded_channel, busy_poll);
        }
        if off == 0x4C0 {
            if size != 4 || !self.timer.status_pending {
                bail!("Unknown timer post-write status");
            }
            self.timer.status_pending = false;
            return Ok(1); // timer_write_status_bit0 = 1
        }
        if (0x320..=0x32C).contains(&off) && off % 4 == 0 {
            return match self.mao.get(&off) {
                Some(v) if size == 4 => Ok(*v),
                _ => bail!("Unknown MAO interrupt word {off:#x}/{size}"),
            };
        }
        if off == 0x338 && size == 4 {
            if let Some(v) = self.mao_registers.get(&off) {
                return Ok(*v);
            }
        }
        if off != 0x408 || size != 4 {
            bail!("Unknown slow-counter read {off:#x}/{size}");
        }
        Ok(self.ticks(now))
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, now: u64) -> R<()> {
        if SsbiChannels::owns(off) {
            self.sync_rtc(now);
            return self.ssbi.write(off, size, value);
        }
        if off == 0x4C4 {
            if size != 4 {
                bail!("Unknown timer compare write");
            }
            self.timer.value = value;
            self.timer.last_write_counter = self.ticks(now);
            self.timer.status_pending = true;
            self.timer.armed = true;
            return Ok(());
        }
        if (0x320..=0x32C).contains(&off) && off % 4 == 0 {
            if size != 4 {
                bail!("Unknown MAO interrupt write");
            }
            if off != 0x320 {
                self.mao.insert(off, value);
            }
            return Ok(());
        }
        let constant = match off {
            0x310 => value == 0x80,
            0x33C => value == 0 || value == 4,
            0x36C => value == 0,
            0x344 => value == 1,
            0x318 => value == 0x63_0008,
            0x338 => true,
            _ => false,
        };
        if size == 4 && constant {
            self.mao_registers.insert(off, value);
            return Ok(());
        }
        if off == 0x40C && size == 4 && value == 1 {
            return Ok(()); // watchdog kick; expiry not modeled
        }
        if off == 0x410 && size == 4 && value <= 1 {
            return Ok(()); // dog_autokick enable, recorded only
        }
        bail!("Unknown slow-counter write {off:#x}/{size}")
    }
}

crate::snap_struct!(ByteRegs { values, pwr_model, pwr_down, pwr_pending, rtc_offset, rtc_seconds; skip name });
crate::snap_struct!(Adie { regs, adc_codes });
crate::snap_struct!(SsbiChannels { pmic, adie, control, done_pending, read_data });
crate::snap_struct!(TimerCompare { value, last_write_counter, status_pending, armed });
crate::snap_struct!(SlowCounter { mao, mao_registers, timer, ssbi; skip instructions_per_tick });
