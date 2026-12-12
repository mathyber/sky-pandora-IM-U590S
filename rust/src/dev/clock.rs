//! Clock, DMOV, CGC, RX front-end and SBI request words (devices.py lines 10-1336).
use super::{map_of, Map, Windows, R, W_DL, W_RXFE, W_SBI};
use super::sbi::ByteRegs;
use crate::bail;
use std::collections::{BTreeMap, HashMap, HashSet};

// ---------------------------------------------------------------- SDCC
/// Status bits: the jump table of HAL_sdcc_StatusCheckFlag (0x011A3280), Qualcomm MCI layout
/// (docs/SD_CARD_RU.md).
pub mod sdcc_status {
    pub const CMD_TIMEOUT: u32 = 0x04;
    pub const CMD_RESPONSE_END: u32 = 0x40;
    pub const CMD_SENT: u32 = 0x80;
    pub const DATA_END: u32 = 0x100;
    pub const DATA_BLOCK_END: u32 = 0x400;
    pub const TX_FIFO_EMPTY: u32 = 0x4_0000;
    pub const RX_DATA_AVAILABLE: u32 = 0x20_0000;
    /// The card released busy after programming (HAL flag 11), for commands with PROG_ENA.
    pub const PROGRAM_DONE: u32 = 0x80_0000;
}
/// COMMAND bit 11: report PROGRAM_DONE when the card finishes programming.
const SDCC_PROG_ENA: u32 = 0x800;
pub struct Sdcc {
    values: Map,
    status: u32,
    pub command_count: u32,
    /// Memory card in the slot (`--sd-card`); None: empty slot (the reference trace).
    pub card: Option<crate::dev::sdcard::SdCard>,
    /// Data of the last command waiting for the data path (card to host).
    rx_pending: Vec<u8>,
    /// Bytes the host can read from the FIFO now.
    rx_fifo: Vec<u8>,
    rx_pos: usize,
    /// Write in progress: byte address, bytes expected, bytes received.
    tx: Option<(u64, usize)>,
    tx_data: Vec<u8>,
    /// PROG_ENA command waiting for the end of its write data.
    program_pending: bool,
}
impl Sdcc {
    pub const BASE: u32 = 0x5000_0000;
    /// sdcc_ctrl0_isr: tramp 0x5C -> HAL 0x61 -> second-level group 4 (status 0x80000490,
    /// enable 0x8000044C bit 0, clear 0x8000041C) -> PIC vector 29.
    pub const PIC_VECTOR: u32 = 29;
    pub const GROUP_ENABLE: u32 = 0x44C;
    pub const GROUP_STATUS: u32 = 0x490;
    pub const GROUP_BIT: u32 = 1;
    /// Interrupt request: STATUS & MASK0 (0x3C), only with a card (the empty slot never
    /// enabled one in the reference trace).
    pub fn irq_pending(&self) -> bool {
        self.card.is_some() && self.status & self.values[&0x3C] != 0
    }
    /// FIFO window (PL180 0x80..0xBC).
    const FIFO: std::ops::Range<u32> = 0x80..0xC0;
    pub fn new() -> Self {
        let mut values = Map::new();
        for o in [0x00, 0x04, 0x08, 0x0C, 0x24, 0x28, 0x2C, 0x3C, 0x40] {
            values.insert(o, 0);
        }
        Sdcc { values, status: 0, command_count: 0, card: None, rx_pending: Vec::new(),
               rx_fifo: Vec::new(), rx_pos: 0, tx: None, tx_data: Vec::new(), program_pending: false }
    }
    pub fn insert_card(&mut self, image: Option<std::path::PathBuf>) {
        self.card = Some(crate::dev::sdcard::SdCard::new(image));
        for o in [0x10, 0x14, 0x18, 0x1C, 0x20] {
            self.values.insert(o, 0);
        }
    }
    /// Empty slot again: the reset state of the reference model.
    pub fn remove_card(&mut self) {
        let command_count = self.command_count;
        *self = Sdcc::new();
        self.command_count = command_count;
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        if size != 4 {
            bail!("Unsupported SDCC read {off:#x}/{size}");
        }
        if off == 0x34 {
            return Ok(self.status);
        }
        if self.card.is_some() && Self::FIFO.contains(&off) {
            let mut word = 0u32;
            for i in 0..4 {
                word |= (self.rx_fifo.get(self.rx_pos).copied().unwrap_or(0) as u32) << (8 * i);
                self.rx_pos += 1;
            }
            if self.rx_pos >= self.rx_fifo.len() {
                self.status &= !sdcc_status::RX_DATA_AVAILABLE;
            }
            return Ok(word);
        }
        match self.values.get(&off) {
            Some(v) => Ok(*v),
            None => bail!("Unknown SDCC read {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if self.card.is_some() && size == 4 && Self::FIFO.contains(&off) {
            return self.fifo_write(value);
        }
        if size != 4 || !(self.values.contains_key(&off) || off == 0x38) {
            bail!("Unknown SDCC write {off:#x}/{size}");
        }
        if off == 0x38 {
            self.status &= !value;
            return Ok(());
        }
        if off == 0x0C && value & 0x400 != 0 {
            if self.card.is_some() {
                self.values.insert(off, value);
                return self.card_command(value);
            }
            if value & !0x7FF != 0 || value & 0x300 != 0 {
                bail!("SDCC active command {value:#x}, argument {:#x}", self.values[&0x08]);
            }
            // Empty slot: commands expecting a response time out, others complete as sent.
            self.status |= if value & 0x40 != 0 { 0x04 } else { 0x80 };
            self.command_count += 1;
        }
        if off == 0x2C && value & 1 != 0 {
            if self.card.is_none() {
                bail!("SDCC data transfer is not modeled");
            }
            self.values.insert(off, value);
            return self.start_data(value);
        }
        self.values.insert(off, value);
        Ok(())
    }

    fn card_command(&mut self, value: u32) -> R<()> {
        use crate::dev::sdcard::{Response, Transfer};
        if value & 0x300 != 0 || value & !0x1FFF != 0 {
            bail!("SDCC command bits {value:#x} with a card, argument {:#x}", self.values[&0x08]);
        }
        let index = value & 0x3F;
        let arg = self.values[&0x08];
        self.command_count += 1;
        if std::env::var_os("SKYEMU_SD_TRACE").is_some() {
            eprintln!("sdcc: COMMAND {value:#06x} ARGUMENT {arg:#x}");
        }
        let (response, transfer) = self.card.as_mut().unwrap().command(index, arg);
        let wants = value & 0x40 != 0;
        match response {
            _ if !wants => self.status |= sdcc_status::CMD_SENT,
            Response::None => self.status |= sdcc_status::CMD_TIMEOUT,
            Response::Short(r) => {
                self.values.insert(0x10, index);
                self.values.insert(0x14, r);
                self.status |= sdcc_status::CMD_RESPONSE_END;
            }
            Response::Long(r) => {
                self.values.insert(0x10, 0x3F);
                for i in 0..4u32 {
                    self.values.insert(0x14 + 4 * i, (r >> (96 - 32 * i)) as u32);
                }
                self.status |= sdcc_status::CMD_RESPONSE_END;
            }
        }
        let writes = matches!(transfer, Transfer::Write { .. });
        match transfer {
            Transfer::None => {}
            Transfer::Read(data) => self.rx_pending = data,
            Transfer::Write { address, len } => {
                self.tx = Some((address, len));
                self.tx_data.clear();
            }
        }
        // Programming is instant: busy ends with the write data, or at once without data.
        if value & SDCC_PROG_ENA != 0 {
            if writes || self.tx.is_some() {
                self.program_pending = true;
            } else {
                self.status |= sdcc_status::PROGRAM_DONE;
            }
        }
        Ok(())
    }

    /// DATACTRL enable: blocksize << 4, bit 1 direction (card to host), bit 3 DMA.
    fn start_data(&mut self, control: u32) -> R<()> {
        if std::env::var_os("SKYEMU_SD_TRACE").is_some() {
            eprintln!("sdcc: DATACTRL {control:#x} DATALENGTH {:#x} status {:#x}", self.values[&0x28], self.status);
        }
        // DMA (bit 3): the same FIFO, drained or filled by a data mover box command.
        let len = self.values[&0x28] as usize;
        if control & 2 != 0 {
            let mut data = std::mem::take(&mut self.rx_pending);
            let card = self.card.as_mut().unwrap();
            while data.len() < len {
                match card.stream_next() {
                    Some(b) => data.extend(b),
                    None => break,
                }
            }
            data.resize(len, 0);
            self.rx_fifo = data;
            self.rx_pos = 0;
            self.status |= sdcc_status::RX_DATA_AVAILABLE | sdcc_status::DATA_END | sdcc_status::DATA_BLOCK_END;
        } else {
            if self.tx.is_none() {
                bail!("SDCC write data phase without a write command (DATACTRL {control:#x})");
            }
            self.status |= sdcc_status::TX_FIFO_EMPTY;
        }
        Ok(())
    }

    /// FIFO window for the data mover: physical addresses of the FIFO words.
    pub fn fifo_address(address: u32) -> bool {
        address >= Self::BASE + Self::FIFO.start && address < Self::BASE + Self::FIFO.end
    }
    /// Bytes waiting in the receive FIFO (card to host).
    pub fn fifo_readable(&self) -> usize {
        self.rx_fifo.len().saturating_sub(self.rx_pos)
    }
    /// A write data phase is running (DATACTRL enabled towards the card).
    pub fn fifo_writable(&self) -> bool {
        self.tx.is_some() && self.values[&0x2C] & 3 == 1
    }
    pub fn fifo_read_word(&mut self) -> R<u32> {
        self.read(Self::FIFO.start, 4)
    }
    pub fn fifo_write_word(&mut self, value: u32) -> R<()> {
        self.write(Self::FIFO.start, 4, value)
    }
    fn fifo_write(&mut self, value: u32) -> R<()> {
        let Some((address, len)) = self.tx else {
            bail!("SDCC FIFO write {value:#x} without a write command");
        };
        self.tx_data.extend_from_slice(&value.to_le_bytes());
        let want = (self.values[&0x28] as usize).max(len);
        if self.tx_data.len() >= want {
            let data = std::mem::take(&mut self.tx_data);
            self.card.as_mut().unwrap().write_bytes(address, &data[..want]);
            if std::env::var_os("SKYEMU_SD_TRACE").is_some() {
                eprintln!("sdcc: write data {want:#x} bytes at {address:#x} stored");
            }
            self.tx = None;
            self.status |= sdcc_status::DATA_END | sdcc_status::DATA_BLOCK_END;
            if std::mem::take(&mut self.program_pending) {
                self.status |= sdcc_status::PROGRAM_DONE;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- simple early clock words
/// MiscClockControl: 9-bit latch at 0x80000014, initial 0x1FF.
pub struct MiscClock {
    pub value: u32,
}
impl MiscClock {
    pub fn read(&mut self, size: u32) -> R<u32> {
        if size != 4 {
            bail!("Unknown misc clock initial value or unsupported width");
        }
        Ok(self.value)
    }
    pub fn write(&mut self, size: u32, value: u32) -> R<()> {
        if size != 4 || value & !0x1FF != 0 {
            bail!("Unsupported misc clock control write");
        }
        self.value = value;
        Ok(())
    }
}

/// ClockBootControl, retained bits 0.
pub struct ClockBoot {
    values: Map,
}
impl ClockBoot {
    pub fn new() -> Self {
        ClockBoot { values: map_of(&[(0, 0), (4, 0), (0x158, 0)]) }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown clock boot word {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || ![0, 4, 0x158].contains(&off) {
            bail!("Unsupported clock boot write {off:#x}/{value:#x}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// PLLRegisters, initial mode 0.
pub struct Pll {
    values: Map,
}
const PLL_MODES: [u32; 4] = [0x30, 0x4C, 0x68, 0x84];
impl Pll {
    pub fn new() -> Self {
        Pll { values: PLL_MODES.iter().map(|m| (*m, 0)).collect() }
    }
    pub fn owns(off: u32) -> bool {
        PLL_MODES.iter().any(|m| off >= *m && off < m + 24 && (off - m) % 4 == 0)
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown PLL register value {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !Self::owns(off) {
            bail!("Unsupported PLL register write {off:#x}/{value:#x}");
        }
        if PLL_MODES.contains(&off) && value & !15 != 0 {
            bail!("PLL mode supports only the observed four bits");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// MCLKRegisters, initial word 0 and divider bits 0.
pub struct Mclk {
    values: Map,
}
impl Mclk {
    pub const OFFSETS: [u32; 6] = [0x104, 0x108, 0x21C, 0x118, 0x13C, 0x200];
    pub fn new() -> Self {
        Mclk { values: map_of(&[(0x104, 0), (0x108, 0), (0x21C, 0), (0x118, 0)]) }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 && off != 0x200 => Ok(*v),
            _ => bail!("Unknown MCLK register {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !Self::OFFSETS.contains(&off) {
            bail!("Unsupported MCLK write {off:#x}/{value:#x}");
        }
        if off == 0x118 && value & 0xC000_0000 != 0 {
            bail!("Unsupported high MCLK divider bits");
        }
        if off == 0x200 && value > 1 {
            bail!("Unsupported MCLK switch command");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// ClockInversionRegisters 0x124/0x128, initial 0.
pub struct ClockInversion {
    values: Map,
}
impl ClockInversion {
    pub fn new() -> Self {
        ClockInversion { values: map_of(&[(0x124, 0), (0x128, 0)]) }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown clock inversion word {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !(off == 0x124 || off == 0x128) {
            bail!("Unsupported clock inversion write {off:#x}/{value:#x}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// MemoryRefreshRegisters at 0x80001000.
pub struct MemoryRefresh {
    pub value: Option<u32>,
}
impl MemoryRefresh {
    pub const BASE: u32 = 0x8000_1000;
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        bail!("Unknown MPMC refresh read {off:#x}/{size}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if off != 0x24 || size != 4 {
            bail!("Unsupported MPMC refresh write {off:#x}/{value:#x}");
        }
        self.value = Some(value);
        Ok(())
    }
}

// ---------------------------------------------------------------- hw_misc (aux clock part)
pub struct HwMisc {
    values: Map,
    initial_word: u32,
}
impl HwMisc {
    pub const OFFSETS: [u32; 4] = [0x808, 0x80C, 0x830, 0x814];
    fn preserved(off: u32) -> Option<u32> {
        match off {
            0x808 => Some(0x00FF_CD87),
            0x80C => Some(0x3000_0000),
            _ => None,
        }
    }
    pub fn read(&mut self, off: u32, size: u32, discarded: bool) -> R<u32> {
        if size != 4 || !Self::OFFSETS.contains(&off) {
            bail!("Unknown hw_misc read {off:#x}/{size}");
        }
        if let Some(v) = self.values.get(&off) {
            return Ok(*v);
        }
        if discarded && off == 0x830 {
            return Ok(0);
        }
        if let (Some(mask), false) = (Self::preserved(off), discarded) {
            return Ok(self.initial_word & mask);
        }
        bail!("Unknown initial hw_misc word {off:#x}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !Self::OFFSETS.contains(&off) {
            bail!("Unknown hw_misc write {off:#x}/{size}");
        }
        if off == 0x814 && value > 1 {
            bail!("Unobserved hw_misc value {off:#x}={value:#x}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

// ---------------------------------------------------------------- aux SSBI channels 0x90005580..
pub struct AuxSsbi {
    busy_bit0: u32,
    values: Map,
    pub rtr: ByteRegs,  // channel 1
    pub bbrx: ByteRegs, // channel 2
    armed: Option<u32>,
    done_channel: Option<u32>,
    read_data: Option<u32>,
}
impl AuxSsbi {
    pub fn owns(off: u32) -> bool {
        if [0x600, 0x604, 0x614, 0x60C, 0x610].contains(&off) {
            return true;
        }
        if off < 0x580 || off >= 0x580 + 3 * 0x28 {
            return false;
        }
        let rel = (off - 0x580) % 0x28;
        [0x0, 0x4, 0xC, 0x18, 0x8, 0x10, 0x1C, 0x20].contains(&rel)
    }
    fn rel(off: u32) -> u32 {
        // Python: (offset - 0x580) % 0x28 with Python modulo (offset >= 0x580 here or busy poll).
        (off.wrapping_sub(0x580) as i64).rem_euclid(0x28) as u32
    }
    pub fn read(&mut self, off: u32, size: u32, busy_poll: bool) -> R<u32> {
        if size == 4 && off == 0x614 {
            if let Some(n) = self.done_channel.take() {
                return Ok(1 << (n + 2));
            }
        }
        let rel = Self::rel(off);
        if size == 4 && rel == 0x1C && off < 0x600 {
            if let Some(v) = self.read_data.take() {
                return Ok(v);
            }
        }
        if !busy_poll || size != 4 || rel != 0x20 {
            bail!("Unknown aux SSBI channel read {off:#x}/{size}");
        }
        Ok(self.busy_bit0)
    }
    fn command(&mut self, n: u32, value: u32) -> R<()> {
        let ctl = self.values.get(&(0x580 + n * 0x28 + 8)).copied();
        let has_target = n == 1 || n == 2;
        if !has_target
            || ctl.is_none()
            || self.armed != Some(n)
            || self.done_channel.is_some()
            || value & !0x01FF_00FF != 0
            || (value & 0x0100_0000 != 0 && value & 0xFF != 0)
        {
            bail!("Unsupported aux SBI command channel {n}={value:#x}");
        }
        let ctl = ctl.unwrap();
        let slave = (ctl >> 8) & 0x3F;
        let address = (value >> 16) & 0xFF;
        let target = if n == 1 { &mut self.rtr } else { &mut self.bbrx };
        if value & 0x0100_0000 != 0 {
            self.read_data = Some(target.read(slave, address)?);
        } else {
            target.write(slave, address, value & 0xFF);
            self.read_data = None;
        }
        self.armed = None;
        self.done_channel = Some(n);
        Ok(())
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        let rel = Self::rel(off);
        if size != 4 {
            bail!("Unknown aux SSBI channel write {off:#x}/{size}");
        }
        if (off == 0x60C || off == 0x610) && (value == 4 || value == 8 || value == 0x10) {
            let n = 32 - value.leading_zeros() - 3;
            if off == 0x610 {
                self.armed = Some(n);
            } else if self.armed != Some(n) {
                bail!("Unexpected aux SSBI word order {off:#x}={value:#x}");
            }
            self.values.insert(off, value);
            return Ok(());
        }
        if rel == 0x10 && off < 0x600 {
            return self.command((off - 0x580) / 0x28, value);
        }
        if off == 0x60C || off == 0x610 || off == 0x614 || rel == 0x1C || rel == 0x20 {
            bail!("Unknown aux SSBI channel write {off:#x}={value:#x}");
        }
        let ok = if off == 0x600 {
            value == 0
        } else if off == 0x604 || rel == 0x8 {
            true
        } else {
            match rel {
                0x0 | 0x4 | 0xC => value == 1,
                0x18 => value == 0x14E5,
                _ => false,
            }
        };
        if !ok {
            bail!("Unexpected aux SSBI channel value {off:#x}={value:#x}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

// ---------------------------------------------------------------- sleep controllers
pub struct SleepControllers {
    status: u32,
    values: [Map; 2],
    acked: [HashSet<u32>; 2],
}
impl SleepControllers {
    fn split(off: u32) -> Option<(usize, u32)> {
        let rel = off.checked_sub(0x200)?;
        if rel >= 0x44 * 2 {
            return None;
        }
        Some(((rel / 0x44) as usize, rel % 0x44))
    }
    pub fn owns(off: u32) -> bool {
        Self::split(off).is_some()
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        let (n, field) = Self::split(off).unwrap();
        if size == 4 && field == 0x24 {
            return Ok(self.status);
        }
        if size == 4 && (field == 0x10 || field == 0x18) {
            let source = if field == 0x10 { 0x0C } else { 0x14 };
            if self.acked[n].contains(&source) {
                return Ok(1);
            }
        }
        if size == 4 && field != 0x10 && field != 0x18 {
            if let Some(v) = self.values[n].get(&field) {
                return Ok(*v);
            }
        }
        bail!("Unknown sleep controller {n} read +{field:#x}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        let (n, field) = Self::split(off).unwrap();
        if size != 4 || ![0x0C, 0x14, 0x08].contains(&field) {
            bail!("Unknown sleep controller {n} write +{field:#x}={value:#x}");
        }
        self.values[n].insert(field, value);
        if field == 0x0C || field == 0x14 {
            self.acked[n].insert(field);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- auxiliary clock 0x90005000
#[derive(Default, Clone, Copy)]
pub struct AuxReadFlags {
    pub discarded_clear: bool,
    pub discarded_pulse: bool,
    pub discarded_hw_misc: bool,
    pub busy_poll: bool,
}

pub struct AuxClock {
    sleepctl: SleepControllers,
    pdm_values: Map,
    hw_misc: HwMisc,
    pub ssbi: AuxSsbi,
    value: Option<u32>,
    initial_read: bool,
    initial_written: bool,
    clear_read: bool,
    clear_written: bool,
    control04: u32,
    parameters: Map,
    pulse_phase: u32,
    pulse_read_pending: bool,
}
const AUX_PARAMETERS: [u32; 30] = [
    0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C, 0x40, 0x44, 0x48,
    0x4C, 0x50, 0x54, 0x58, 0x5C, 0x60, 0x64, 0x68, 0x8C, 0x90, 0x94, 0xAC, 0xB0, 0xBC, 0x838,
];
impl AuxClock {
    pub const BASE: u32 = 0x9000_5000;
    const WIN: u8 = W_RXFE | W_SBI;
    pub fn new() -> Self {
        AuxClock {
            sleepctl: SleepControllers { status: 1, values: [Map::new(), Map::new()], acked: [HashSet::new(), HashSet::new()] },
            pdm_values: Map::new(),
            hw_misc: HwMisc { values: Map::new(), initial_word: 0 },
            ssbi: AuxSsbi {
                busy_bit0: 0,
                values: Map::new(),
                rtr: ByteRegs::new("RTR6285", &[(0x0E, 16), (0xE7, 0), (0x51, 128)], None),
                bbrx: ByteRegs::new("BBRX", &[(0x01, 0)], None),
                armed: None,
                done_channel: None,
                read_data: None,
            },
            value: None,
            initial_read: false,
            initial_written: false,
            clear_read: false,
            clear_written: false,
            control04: 0,
            parameters: map_of(&[(0x94, 0), (0x90, 0), (0x838, 0)]),
            pulse_phase: 0,
            pulse_read_pending: false,
        }
    }
    pub fn read(&mut self, w: &mut Windows, off: u32, size: u32, f: AuxReadFlags) -> R<u32> {
        if let Some(r) = w.read(Self::WIN, Self::BASE + off, size) {
            return r;
        }
        if SleepControllers::owns(off) && !f.busy_poll {
            return self.sleepctl.read(off, size);
        }
        let any_flag = f.discarded_clear || f.discarded_pulse || f.discarded_hw_misc || f.busy_poll;
        if size == 4 && !any_flag {
            if let Some(v) = self.pdm_values.get(&off) {
                return Ok(*v);
            }
        }
        if f.busy_poll || AuxSsbi::owns(off) {
            return self.ssbi.read(off, size, f.busy_poll);
        }
        if (off, size) == (0x9C, 4) {
            return Ok(0x4000); // mdsp_clocks_off = 1
        }
        if HwMisc::OFFSETS.contains(&off) || f.discarded_hw_misc {
            return self.hw_misc.read(off, size, f.discarded_hw_misc);
        }
        if f.discarded_pulse {
            if off != 0xC || size != 4 || self.pulse_read_pending {
                bail!("Unknown discarded clock pulse read");
            }
            self.pulse_read_pending = true;
            return Ok(0);
        }
        if f.discarded_clear {
            if off != 0 || size != 4 || !self.initial_written || self.clear_read {
                bail!("Unsupported discarded auxiliary clock clear read");
            }
            self.clear_read = true;
            return Ok(0);
        }
        if size == 4 && off != 0xBC {
            if let Some(v) = self.parameters.get(&off) {
                return Ok(*v);
            }
        }
        if (off, size) == (4, 4) {
            return Ok(self.control04);
        }
        if off == 0 && size == 4 && self.clear_written {
            return Ok(self.value.unwrap_or(0));
        }
        if off != 0 || size != 4 || self.initial_read || self.initial_written {
            bail!("Unsupported auxiliary clock-init read");
        }
        self.initial_read = true;
        Ok(0)
    }
    pub fn write(&mut self, w: &mut Windows, off: u32, size: u32, value: u32) -> R<()> {
        if let Some(r) = w.write(Self::WIN, Self::BASE + off, size, value) {
            return r;
        }
        if SleepControllers::owns(off) {
            return self.sleepctl.write(off, size, value);
        }
        if size == 4 && (off == 0x868 || off == 0x86C) {
            self.pdm_values.insert(off, value);
            return Ok(());
        }
        if AuxSsbi::owns(off) {
            return self.ssbi.write(off, size, value);
        }
        if HwMisc::OFFSETS.contains(&off) {
            return self.hw_misc.write(off, size, value);
        }
        if off == 0xC {
            let expected = if self.pulse_phase == 0 { 1 } else { 0 };
            if size != 4 || !self.pulse_read_pending || value != expected {
                bail!("Unknown clock pulse command");
            }
            self.pulse_read_pending = false;
            self.pulse_phase ^= 1;
            return Ok(());
        }
        if size == 4 && (off == 0x81C || off == 0x504) && value == 1 {
            return Ok(());
        }
        if (off, size) == (4, 4) {
            if value > 3 {
                bail!("Unsupported auxiliary clock 0x04 write {value:#x}");
            }
            self.control04 = value;
            return Ok(());
        }
        if size == 4 && AUX_PARAMETERS.contains(&off) {
            if off == 0x838 && value & !0x3FF != 0 {
                bail!("Unsupported high DMOV clock bits");
            }
            if off == 0x94 && value & 0xC000_0000 != 0 {
                bail!("Unsupported high auxiliary clock 0x94 bits");
            }
            if off == 0x90 && value & !0x7F_FFFF != 0 {
                bail!("Unsupported high auxiliary clock 0x90 bits");
            }
            if off == 0xBC && value > 1 {
                bail!("Unsupported auxiliary clock switch command");
            }
            self.parameters.insert(off, value);
            return Ok(());
        }
        if off == 0 && size == 4 && value == 0 && self.clear_read && !self.clear_written {
            self.clear_written = true;
            self.value = Some(value);
            return Ok(());
        }
        if off == 0 && size == 4 && self.clear_written {
            self.value = Some(value);
            return Ok(());
        }
        if off != 0 || size != 4 || value != 0xFFFF_FFFF || self.initial_written || !self.initial_read {
            bail!("Unsupported auxiliary clock-init write");
        }
        self.initial_written = true;
        self.value = Some(value);
        Ok(())
    }
}

// ---------------------------------------------------------------- DMOV 0x90400000
#[derive(Default, Clone, Copy, PartialEq)]
pub enum DmovRead {
    #[default]
    Plain,
    CiDiscarded,
    ChannelStatus,
    ChannelResult,
    DebugBit0,
    StartStatus,
    StartFifo,
}
#[derive(Default, Clone, Copy, PartialEq)]
pub enum DmovWrite {
    #[default]
    Plain,
    Debug,
    Channel,
}

pub struct Dmov {
    start_status_bits: u32,
    start_drain: Option<(u32, u32)>,
    start_drain_remaining: u32,
    debug_bit0: u32,
    channel_configuration: Map,
    value: u32,
    ci_read_pending: Option<u32>,
    device_init_phase: u32,
    probe: Option<(u32, u32)>,
    probe_remaining: u32,
    /// Channel commands (docs/SD_CARD_RU.md): (domain * 16 + channel, CMD_PTR value) waiting
    /// for the machine to run them, and result words per channel not read yet.
    pub queued: Vec<(u32, u32)>,
    results: BTreeMap<u32, Vec<u32>>,
    pub commands_done: u64,
    /// FLUSH0 writes (0x080 + 4 * channel): channels whose queued command the machine ends.
    pub flushes: Vec<u32>,
    /// Channels that ended with a flush: their FLUSH0..5 state words read as 0 (no residue
    /// reported; the UART driver takes the byte count from RX_TOTAL_SNAP).
    flushed_channels: std::collections::BTreeSet<u32>,
}
impl Dmov {
    /// PIC source of dmov_dev0_isr: tramp 0x3A -> HAL 0x38 -> vector 16 (bank 0, 0x10000).
    pub const PIC_VECTOR: u32 = 16;
    /// Result word of a finished command: valid (bit 31) and done (bit 1).
    pub const RESULT_DONE: u32 = 0x8000_0002;
    pub fn complete(&mut self, channel: u32) {
        self.results.entry(channel).or_default().push(Self::RESULT_DONE);
        self.commands_done += 1;
    }
    /// Result word of a flushed command: valid (bit 31) and flush (bit 2), as in msm_dmov.
    pub const RESULT_FLUSHED: u32 = 0x8000_0004;
    pub fn flushed(&mut self, channel: u32) {
        self.results.entry(channel).or_default().push(Self::RESULT_FLUSHED);
        self.flushed_channels.insert(channel);
        self.commands_done += 1;
    }
    pub fn irq_pending(&self) -> bool {
        self.results.values().any(|r| !r.is_empty())
    }
    fn channel_reads(&mut self, off: u32, size: u32) -> Option<u32> {
        let (domain, word) = (off / 0x400, off % 0x400);
        if size != 4 || domain >= 4 || word % 4 != 0 {
            return None;
        }
        let channel = |w: u32, base: u32| domain * 16 + (w - base) / 4;
        match word {
            // RSLT: pops one result word, 0 when none.
            0x40..=0x7C => {
                let r = self.results.entry(channel(word, 0x40)).or_default();
                Some(if r.is_empty() { 0 } else { r.remove(0) })
            }
            // STATUS: CMD_PTR_RDY always; result count (bits 29..31) and RSLT_VALID (bit 1).
            0x200..=0x23C => {
                let count = self.results.get(&channel(word, 0x200)).map_or(0, |r| r.len() as u32).min(7);
                Some(1 | (count << 29) | if count != 0 { 2 } else { 0 })
            }
            // FLUSH0..FLUSH5 state of a flushed channel.
            0x80..=0x1FC if self.flushed_channels.contains(&channel(word, 0x80 + (word - 0x80) / 0x40 * 0x40)) => Some(0),
            // SEC_DOMAIN_IRQ_STATUS: channels of this domain with results.
            0x380 => Some((0..16).filter(|c| self.results.get(&(domain * 16 + c)).map_or(false, |r| !r.is_empty()))
                                 .fold(0, |m, c| m | 1 << c)),
            _ => None,
        }
    }
    pub const BASE: u32 = 0x9040_0000;
    pub fn ci_offset(off: u32) -> bool {
        (0x390..0x3A4).contains(&off) && off % 4 == 0
    }
    pub fn new() -> Self {
        Dmov {
            start_status_bits: 0,
            start_drain: None,
            start_drain_remaining: 0,
            debug_bit0: 0,
            channel_configuration: Map::new(),
            value: 0,
            ci_read_pending: None,
            device_init_phase: 0,
            probe: None,
            probe_remaining: 0,
            queued: Vec::new(),
            results: BTreeMap::new(),
            commands_done: 0,
            flushes: Vec::new(),
            flushed_channels: Default::default(),
        }
    }
    fn word_range(word: u32, lo: u32, hi: u32) -> bool {
        word >= lo && word < hi && word % 4 == 0
    }
    pub fn read(&mut self, off: u32, size: u32, kind: DmovRead) -> R<u32> {
        match kind {
            DmovRead::StartStatus => {
                let (domain, word) = (off / 0x400, off % 0x400);
                if size != 4 || domain >= 4 || !Self::word_range(word, 0x200, 0x220) {
                    bail!("Unknown DMOV channel start status");
                }
                let count = if self.start_status_bits & 0x1800_0000 == 0 { self.start_status_bits >> 29 } else { 0 };
                self.start_drain_remaining = count;
                self.start_drain = if count != 0 { Some(((word - 0x200) / 4, domain)) } else { None };
                return Ok(self.start_status_bits);
            }
            DmovRead::StartFifo => {
                let ok = match self.start_drain {
                    Some((ch, dom)) => size == 4 && self.start_drain_remaining > 0 && off == 0x40 + 4 * ch + 0x400 * dom,
                    None => false,
                };
                if !ok {
                    bail!("Unknown DMOV channel start FIFO read");
                }
                self.start_drain_remaining -= 1;
                if self.start_drain_remaining == 0 {
                    self.start_drain = None;
                }
                return Ok(0);
            }
            DmovRead::DebugBit0 => {
                if size != 4 || !Self::word_range(off, 0x280, 0x2A0) {
                    bail!("Unknown DMOV debug bit zero");
                }
                return Ok(self.debug_bit0);
            }
            DmovRead::ChannelStatus => {
                if size != 4 {
                    bail!("Unknown discarded DMOV channel read width");
                }
                let (domain, word) = (off / 0x400, off % 0x400);
                if domain >= 4 || !Self::word_range(word, 0x200, 0x220) || self.probe.is_some() {
                    bail!("Unknown discarded DMOV channel status read");
                }
                self.probe = Some(((word - 0x200) / 4, domain));
                self.probe_remaining = 8;
                return Ok(0);
            }
            DmovRead::ChannelResult => {
                if size != 4 {
                    bail!("Unknown discarded DMOV channel read width");
                }
                let ok = match self.probe {
                    Some((ch, dom)) => self.probe_remaining > 0 && off == 0x40 + 4 * ch + 0x400 * dom,
                    None => false,
                };
                if !ok {
                    bail!("Unknown discarded DMOV result FIFO read");
                }
                self.probe_remaining -= 1;
                if self.probe_remaining == 0 {
                    self.probe = None;
                }
                return Ok(0);
            }
            DmovRead::CiDiscarded => {
                if size != 4 || !Self::ci_offset(off) || self.ci_read_pending != Some(off) {
                    bail!("Unknown discarded DMOV CI read");
                }
                self.ci_read_pending = None;
                return Ok(0);
            }
            DmovRead::Plain => {}
        }
        if size == 4 {
            if let Some(v) = self.channel_configuration.get(&off) {
                return Ok(*v);
            }
        }
        if (off, size) != (0x3D8, 4) {
            if let Some(v) = self.channel_reads(off, size) {
                return Ok(v);
            }
            bail!("Unknown DMOV bus control initial value");
        }
        Ok(self.value)
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, kind: DmovWrite) -> R<()> {
        match kind {
            DmovWrite::Channel => {
                if size != 4 || !Self::word_range(off, 0x240, 0x260) || value & !0xFFFF_08FF != 0 {
                    bail!("Unknown DMOV channel configuration");
                }
                self.channel_configuration.insert(off, value);
                return Ok(());
            }
            DmovWrite::Debug => {
                if size != 4 || !Self::word_range(off, 0x280, 0x2A0) || !(value == 0 || value == 2) {
                    bail!("Unknown DMOV debug control command");
                }
                return Ok(());
            }
            DmovWrite::Plain => {}
        }
        if off == 0x3D0 {
            let valid = if self.device_init_phase == 0 { value == 0xFFFF_FFFF } else { value & 0x1FF == 0 };
            if size != 4 || !valid {
                bail!("Unknown DMOV device initialization command");
            }
            self.device_init_phase ^= 1;
            return Ok(());
        }
        if Self::ci_offset(off) {
            let lo = (value >> 16) & 255;
            let hi = (value >> 24) & 255;
            let valid = value == 0 || (value & 0xFFF0 == 0 && [1, 2, 4, 8].contains(&(value & 15)) && lo <= hi && hi < 255);
            if size != 4 || !valid {
                bail!("Unknown DMOV CI configuration");
            }
            self.ci_read_pending = if value != 0 { Some(off) } else { None };
            return Ok(());
        }
        let expected = if Self::word_range(off, 0x280, 0x2A0) {
            Some(2)
        } else if Self::word_range(off, 0x240, 0x260) {
            Some(0x8F)
        } else {
            None
        };
        if size == 4 && expected == Some(value) {
            if Self::word_range(off, 0x240, 0x260) {
                self.channel_configuration.insert(off, value);
            }
            return Ok(());
        }
        // FLUSH0 (0x080 + 4 * channel per domain), bit 31 = graceful flush.
        if size == 4 && off / 0x400 < 4 && (0x80..0xC0).contains(&(off % 0x400)) && off % 4 == 0 {
            if value & 0x7FFF_FFFF != 0 {
                bail!("DMOV FLUSH0 {value:#x}: only the flush type bit is modeled");
            }
            self.flushes.push((off / 0x400) * 16 + (off % 0x400 - 0x80) / 4);
            return Ok(());
        }
        // CMD_PTR (0x000 + 4 * channel per domain): the machine runs the command list.
        if size == 4 && off / 0x400 < 4 && off % 0x400 < 0x40 && off % 4 == 0 {
            if value >> 29 != 0 {
                bail!("DMOV CMD_PTR {value:#x}: only the pointer-list mode 0 is modeled");
            }
            self.queued.push(((off / 0x400) * 16 + (off % 0x400) / 4, value));
            return Ok(());
        }
        if (off, size) != (0x3D8, 4) || value & 0x3FF != 0xC0 {
            bail!("Unknown DMOV bus control write");
        }
        self.value = value;
        Ok(())
    }
}

// ---------------------------------------------------------------- clock gate 0x90004000 (+ WCDMA STMR)
pub struct StmrLine {
    pub enable: u32,
    pub status: u32,
    pub clear: u32,
    pub source: u32,
    pub words: (u32, u32),
}
pub const STMR_EVENT_LINES: [StmrLine; 3] = [
    StmrLine { enable: 0x8B0, status: 0x890, clear: 0x8A0, source: 1, words: (0x8C0, 0x900) },
    StmrLine { enable: 0x8B4, status: 0x894, clear: 0x8A4, source: 2, words: (0x900, 0x940) },
    StmrLine { enable: 0x8B8, status: 0x898, clear: 0x8A8, source: 3, words: (0x920, 0x940) },
];
pub const STMR_CX8_PER_FRAME: u64 = 307200;

pub struct ClockGate {
    reads: u32,
    writes: u32,
    rxf_discarded_reads: u32,
    stmr_events: Map,
    stmr_latched: Option<u32>,
    pub stmr_event_status: [u32; 3],
}
impl ClockGate {
    pub const BASE: u32 = 0x9000_4000;
    pub const WIN: u8 = W_DL;
    pub fn new() -> Self {
        ClockGate { reads: 0, writes: 0, rxf_discarded_reads: 0, stmr_events: Map::new(), stmr_latched: None, stmr_event_status: [0; 3] }
    }
    pub fn stmr_event_word(off: u32) -> Option<u32> {
        match off {
            0x8B0 | 0x8B4 | 0x8B8 => Some(0x1FFF_FFFF),
            0x8C0..=0x93C if off % 4 == 0 => Some(0xFF00),
            _ => None,
        }
    }
    pub fn stmr_latch_word(off: u32) -> bool {
        [0x824, 0x830, 0x82C, 0x820, 0x808, 0x80C].contains(&off)
    }
    pub fn stmr_event_offset(off: u32) -> bool {
        [0x890, 0x894, 0x898, 0x8A0, 0x8A4, 0x8A8].contains(&off)
    }
    /// Set status bits of enabled events whose firing time lies in (previous, current].
    pub fn stmr_event_step(&mut self, previous: u64, current: u64) {
        for (index, line) in STMR_EVENT_LINES.iter().enumerate() {
            let enabled = self.stmr_events.get(&line.enable).copied().unwrap_or(0) & 0xFFFF;
            let mut word = line.words.0;
            let mut bit = 0;
            while word < line.words.1 {
                if enabled >> bit & 1 != 0 {
                    if let Some(v) = self.stmr_events.get(&word) {
                        let fire = ((v >> 8) & 0xFF) as u64 * 2048;
                        let crossed = if previous <= current { previous < fire && fire <= current } else { fire > previous || fire <= current };
                        if crossed && self.stmr_event_status[index] >> bit & 1 == 0 {
                            self.stmr_event_status[index] |= 1 << bit;
                        }
                    }
                }
                word += 4;
                bit += 1;
            }
        }
    }
    /// `cx8` is stmr_clock() (only evaluated by callers when needed).
    pub fn read(&mut self, w: &mut Windows, off: u32, size: u32, cx8: u64) -> R<u32> {
        if size == 4 && (off == 0x890 || off == 0x894 || off == 0x898) {
            return Ok(self.stmr_event_status[((off - 0x890) / 4) as usize]);
        }
        if let Some(r) = w.read(Self::WIN, Self::BASE + off, size) {
            return r;
        }
        if (off, size) == (0x80C, 4) {
            return Ok((cx8 / 8) as u32);
        }
        if (off == 0x830 || off == 0x82C) && size == 4 {
            return match self.stmr_latched {
                Some(v) => Ok(v),
                None => bail!("WCDMA STMR latched count read before a latch"),
            };
        }
        if Self::stmr_event_word(off).is_some() {
            return match self.stmr_events.get(&off) {
                Some(v) if size == 4 => Ok(*v),
                _ => bail!("STMR event word {off:#x} read before any write"),
            };
        }
        if (off, size) != (0xD08, 4) || self.reads != 0 || self.writes != 0 {
            bail!("Unknown clock-gate register read");
        }
        self.reads += 1;
        Ok(0)
    }
    pub fn read_rxf_discarded(&mut self, off: u32, size: u32) -> R<u32> {
        if (off, size) != (0xD08, 4) {
            bail!("Unknown clock-gate discarded read");
        }
        self.rxf_discarded_reads += 1;
        Ok(0)
    }
    pub fn write(&mut self, w: &mut Windows, off: u32, size: u32, value: u32, cx8: u64) -> R<()> {
        if size == 4 && (off == 0x8A0 || off == 0x8A4 || off == 0x8A8) {
            if value & !0xFFFF != 0 {
                bail!("STMR event clear {off:#x} = {value:#x} outside 16 events");
            }
            self.stmr_event_status[((off - 0x8A0) / 4) as usize] &= !value;
            return Ok(());
        }
        if let Some(r) = w.write(Self::WIN, Self::BASE + off, size, value) {
            return r;
        }
        if size == 4 && (off == 0x820 || off == 0x808 && value == 4) {
            return Ok(());
        }
        if (off, size, value) == (0x824, 4, 1) {
            if cx8 >= STMR_CX8_PER_FRAME {
                bail!("WCDMA STMR cx8 position {cx8} out of range");
            }
            self.stmr_latched = Some(cx8 as u32);
            return Ok(());
        }
        if (off, size, value) == (0xD08, 4, 0) && self.rxf_discarded_reads != 0 {
            return Ok(());
        }
        if (off, size, value) == (0x970, 4, 0) {
            return Ok(());
        }
        if let Some(fields) = Self::stmr_event_word(off) {
            if size != 4 || value & !fields != 0 {
                bail!("STMR event word {off:#x} write {value:#x} outside table fields");
            }
            self.stmr_events.insert(off, value);
            return Ok(());
        }
        if (off, size, value) == (0x970, 4, 1) {
            return Ok(());
        }
        if (off, size, value) != (0xD08, 4, 1) || self.reads == 0 || self.writes != 0 {
            bail!("Unknown clock-gate register write");
        }
        self.writes += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------- RXFE / DL latches, SBI request words
pub const RXFE_WINDOWS: &[(u32, u32)] = &[
    (0x9000_0400, 0x9000_04E4), (0x9000_0600, 0x9000_06E4), (0x9000_1438, 0x9000_1470),
    (0x9000_5608, 0x9000_560C), (0x9000_1418, 0x9000_1428), (0x9000_2954, 0x9000_295C),
];
pub const RXFE_EXCLUDED: &[u32] = &[0x9000_0494, 0x9000_04A4, 0x9000_0694, 0x9000_06A4];
pub const WCDMA_DL_WINDOWS: &[(u32, u32)] = &[
    (0x9000_100C, 0x9000_103C), (0x9000_1048, 0x9000_104C), (0x9000_1050, 0x9000_1054),
    (0x9000_192C, 0x9000_1930), (0x9000_2924, 0x9000_2954), (0x9000_295C, 0x9000_2960),
    (0x9000_30B4, 0x9000_30C0), (0x9000_4894, 0x9000_4898), (0x9000_48A4, 0x9000_48A8),
    (0x9000_4970, 0x9000_4974), (0x9000_4D00, 0x9000_4D30),
];

pub struct RxfeLatches {
    windows: &'static [(u32, u32)],
    excluded: &'static [u32],
    unwritten: u32,
    values: Map,
}
impl RxfeLatches {
    pub fn new(unwritten: u32, windows: &'static [(u32, u32)], excluded: &'static [u32]) -> Self {
        RxfeLatches { windows, excluded, unwritten, values: Map::new() }
    }
    pub fn owns(&self, a: u32) -> bool {
        !self.excluded.contains(&a) && self.windows.iter().any(|(lo, hi)| *lo <= a && a < *hi)
    }
    pub fn read(&mut self, a: u32, size: u32) -> R<u32> {
        if size != 4 {
            bail!("RXFE read {a:#x}/{size}");
        }
        Ok(self.values.get(&a).copied().unwrap_or(self.unwritten))
    }
    pub fn write(&mut self, a: u32, size: u32, value: u32) -> R<()> {
        if size != 4 {
            bail!("RXFE write {a:#x}/{size}");
        }
        self.values.insert(a, value);
        Ok(())
    }
}

#[derive(Default)]
pub struct SbiHwRequestEnable {
    values: Map,
}
impl SbiHwRequestEnable {
    pub fn owns(&self, a: u32) -> bool {
        [0x9000_550C, 0x9000_554C, 0x8000_4604, 0x8000_4644].contains(&a)
    }
    pub fn read(&mut self, a: u32, _size: u32) -> R<u32> {
        bail!("SBI HW request enable {a:#x} is write-only here")
    }
    pub fn write(&mut self, a: u32, size: u32, value: u32) -> R<()> {
        if size != 4 {
            bail!("SBI HW request enable write {a:#x}/{size}");
        }
        self.values.insert(a, value);
        Ok(())
    }
}

// ---------------------------------------------------------------- CGC banks
pub const LNA_DISCARDED_READS: [(u32, u32); 3] = [(0x0220_E8B2, 0x474), (0x0123_A2C6, 0x410), (0x0123_A2D8, 0x414)];

pub struct Cgc {
    pub base: u32,
    values: Map,
    lna: bool,
    pdm: bool,
    pub gstmr_running: bool,
}
impl Cgc {
    pub const BASES: [u32; 5] = [0x9000_0000, 0x9000_1000, 0x9000_2000, 0x9000_3000, 0x9000_6000];
    pub const WIN: u8 = W_RXFE | W_DL;
    pub fn new(base: u32) -> Self {
        let mut values = Map::new();
        let preserved: &[u32] = match base {
            0x9000_0000 => &[0x494, 0x4A4, 0x694, 0x6A4],
            0x9000_2000 => &[0x42C, 0x430, 0x52C, 0x530],
            _ => &[],
        };
        for o in preserved {
            values.insert(*o, 0);
        }
        if base == 0x9000_1000 {
            values.insert(0x400, 0); // PDM control seed (rf_pdm_control_word = 0)
        }
        Cgc { base, values, lna: base == 0x9000_1000, pdm: true, gstmr_running: base == 0x9000_6000 }
    }
    fn preserved(&self) -> &'static [u32] {
        match self.base {
            0x9000_0000 => &[0x494, 0x4A4, 0x694, 0x6A4],
            0x9000_2000 => &[0x42C, 0x430, 0x52C, 0x530],
            _ => &[],
        }
    }
    fn full_writes(&self) -> &'static [u32] {
        match self.base {
            0x9000_1000 => &[0x03C, 0x040, 0x910, 0x918, 0x900, 0x904, 0x870],
            0x9000_2000 => &[0x008, 0x00C],
            0x9000_3000 => &[0x0A8, 0x0AC],
            0x9000_6000 => &[0x030, 0x01C, 0x004],
            _ => &[],
        }
    }
    /// `gstmr` = (quarter symbols into the frame, frame number), only for bank 0x90006000 +0.
    pub fn read(&mut self, w: &mut Windows, off: u32, size: u32, gstmr: impl FnOnce() -> (i64, u64)) -> R<u32> {
        if let Some(r) = w.read(Self::WIN, self.base + off, size) {
            return r;
        }
        if (size, off) == (4, 0) && self.gstmr_running {
            let (q, frame) = gstmr();
            if !(0..5000).contains(&q) {
                bail!("GSTMR quarter-symbol count {q} out of range");
            }
            return Ok((q as u32) << 4 | ((frame & 1) as u32) << 18);
        }
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown CGC word {:#x}/{size}", self.base + off),
        }
    }
    pub fn read_lna_discarded(&mut self, off: u32, size: u32, pc: u32) -> R<u32> {
        let expected = LNA_DISCARDED_READS.iter().find(|(p, _)| *p == pc).map(|(_, o)| *o);
        if !self.lna || size != 4 || expected != Some(off) {
            bail!("Unknown RX LNA read {:#x}/{size}", self.base + off);
        }
        Ok(0)
    }
    pub fn write(&mut self, w: &mut Windows, off: u32, size: u32, value: u32) -> R<()> {
        if let Some(r) = w.write(Self::WIN, self.base + off, size, value) {
            return r;
        }
        let pa_range = off == 0x404
            && self.values.get(&off).map_or(false, |old| value == old & 0xFFFE3 || value == (old & 0xFFFE3) | 0xC);
        let lna_ok = match off {
            0x404 => value == 0x3060 || value == 0x50A12,
            0x408 => value == 0x24,
            0x40C => value == 1 || value == 0x1001,
            0x410 | 0x414 | 0x474 => value == 0x1001,
            _ => false,
        };
        if self.lna && size == 4 && (lna_ok || pa_range) {
            self.values.insert(off, value);
            return Ok(());
        }
        if self.pdm && size == 4 {
            let pdm_full = self.base == 0x9000_1000 && [0x428, 0x42C, 0x434].contains(&off);
            let pdm_control = self.base == 0x9000_1000 && off == 0x400 && {
                let old = self.values[&0x400];
                value & !old == 0 || value == (old & 0x6D) | 0x300
            };
            if pdm_full || pdm_control {
                self.values.insert(off, value);
                return Ok(());
            }
        }
        let allowed = self.preserved().contains(&off) || self.full_writes().contains(&off);
        if size != 4 || !allowed {
            bail!("Unknown CGC write {:#x}/{size}", self.base + off);
        }
        if self.base == 0x9000_3000 && value != 0 {
            bail!("Only observed CGC zero writes are supported");
        }
        if self.base == 0x9000_6000 && off == 0x004 && self.gstmr_running && value & !0x3FFF0 == 0x18_0000 && (value >> 4) & 0x3FFF < 5000 {
            self.values.insert(off, value);
            return Ok(());
        }
        if self.base == 0x9000_6000 && off == 0x004 && value != 0x18_0000 {
            bail!("GSTMR control word {value:#x} not observed");
        }
        if self.base == 0x9000_6000 && off == 0x01C && !(value == 0xF || value == 0) {
            bail!("GSM core reset word {value:#x} not observed");
        }
        if self.base == 0x9000_6000 && off == 0x030 && value & !0xFF != 0 {
            bail!("CGC 0x90006030 write {value:#x} outside the observed low byte");
        }
        if self.base == 0x9000_1000 {
            let ok = match off {
                0x03C => value == 0 || value == 0x1FF,
                0x040 => value == 2 || value == 0x3F,
                0x910 | 0x918 => value == 0 || value == 0x3F_FFFF,
                0x904 | 0x900 => value == 0,
                0x870 => value == 0x20,
                _ => false,
            };
            if !ok {
                bail!("Unknown CGC full-write value");
            }
        }
        self.values.insert(off, value);
        Ok(())
    }
}

#[allow(dead_code)]
fn _unused(_: HashMap<u32, u32>) {}

crate::snap_struct!(Sdcc { values, status, command_count, card, rx_pending, rx_fifo, rx_pos, tx, tx_data, program_pending });
crate::snap_struct!(MiscClock { value });
crate::snap_struct!(ClockBoot { values });
crate::snap_struct!(Pll { values });
crate::snap_struct!(Mclk { values });
crate::snap_struct!(ClockInversion { values });
crate::snap_struct!(MemoryRefresh { value });
crate::snap_struct!(HwMisc { values, initial_word });
crate::snap_struct!(AuxSsbi { busy_bit0, values, rtr, bbrx, armed, done_channel, read_data });
crate::snap_struct!(SleepControllers { status, values, acked });
crate::snap_struct!(AuxClock { sleepctl, pdm_values, hw_misc, ssbi, value, initial_read, initial_written, clear_read,
                               clear_written, control04, parameters, pulse_phase, pulse_read_pending });
crate::snap_struct!(Dmov { start_status_bits, start_drain, start_drain_remaining, debug_bit0, channel_configuration, value,
                           ci_read_pending, device_init_phase, probe, probe_remaining, queued, results, commands_done, flushed_channels; skip flushes });
crate::snap_struct!(ClockGate { reads, writes, rxf_discarded_reads, stmr_events, stmr_latched, stmr_event_status });
crate::snap_struct!(RxfeLatches { unwritten, values; skip windows, excluded });
crate::snap_struct!(SbiHwRequestEnable { values });
crate::snap_struct!(Cgc { base, values, lna, pdm, gstmr_running });
