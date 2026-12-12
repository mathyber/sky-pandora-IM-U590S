//! External Co ports at 0x38000000 (Yamaha MA sound chip host interface) and the ADIE control
//! words 0x80000A04/0xA34 (devices.py ExternalCoPorts, AdieControl).
use super::{Map, R};
use crate::bail;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Time,
    Address,
    Data,
}

pub struct ExternalCo {
    pub irq_delay: u64,
    irq_flags: [u32; 2], // index 0x00, 0x10
    pub fifo_activity: u64,
    delayed: Option<(Field, u32, u32)>,
    soft_pending: Vec<(u32, u32)>,
    registers: Map,
    intermediate: Map,
    intermediate_selected: Option<u32>,
    internal: HashMap<u32, u32>,
    read_mode: bool,
    packet_address: u32,
    packet_shift: u32,
    packet_done: bool,
    read_ready: bool,
    selected: Option<u32>,
}

fn flag_slot(index: u32) -> Option<usize> {
    match index {
        0x00 => Some(0),
        0x10 => Some(1),
        _ => None,
    }
}

impl ExternalCo {
    pub const BASE: u32 = 0x3800_0000;
    pub fn new() -> Self {
        let registers: Map = [(7, 0x38), (0x64, 0xFF), (0x66, 0xFF), (0x80, 1), (0xB4, 0xFF), (0xB5, 0xFF), (0x3F, 0), (0x3C, 0)]
            .into_iter().collect();
        let intermediate: Map = [(0x38, 0), (0x11, 0), (0x20, 0), (0x21, 0), (0x22, 0)].into_iter().collect();
        let mut internal = HashMap::new();
        // MA_SEQUENCER_CHANNEL_REGISTERS
        for base in [0x05u32, 0x65, 0x115, 0x175, 0x1A9, 0x1AA] {
            for k in 0..16 {
                internal.insert(base + 6 * k, 0);
            }
        }
        internal.insert(0x229, 0);
        // MA_RESET_REGISTERS
        for a in 0xC0..0xD0 {
            internal.insert(a, 0x60);
        }
        for a in 0xD0..0xE0 {
            internal.insert(a, 0x3C);
        }
        ExternalCo {
            irq_delay: 200_000, // ma_irq; enable_irq at instruction 0: fifo_activity = 0
            irq_flags: [0, 0],
            fifo_activity: 0,
            delayed: None,
            soft_pending: Vec::new(),
            registers,
            intermediate,
            intermediate_selected: None,
            internal,
            read_mode: false,
            packet_address: 0,
            packet_shift: 0,
            packet_done: false,
            read_ready: false,
            selected: None,
        }
    }
    fn fifo_drained(&self, now: u64) -> bool {
        now >= self.fifo_activity + self.irq_delay
    }
    fn delayed_byte(&mut self, value: u32) {
        let (field, address, shift) = self.delayed.unwrap();
        match field {
            Field::Time => {
                if value & 0x80 != 0 {
                    self.delayed = Some((Field::Address, 0, 0));
                }
            }
            Field::Address => {
                let address = address | (value & 0x7F) << shift;
                self.delayed = Some(if value & 0x80 != 0 { (Field::Data, address, 0) } else { (Field::Address, address, shift + 7) });
            }
            Field::Data => {
                if address == 0x1D9 || address == 0x1E0 {
                    self.soft_pending.push((address, value & 0x7F));
                }
                self.delayed = Some(if value & 0x80 != 0 { (Field::Time, 0, 0) } else { (Field::Data, address + 1, 0) });
            }
        }
    }
    fn flags(&mut self, index: u32, now: u64) -> u32 {
        if !self.soft_pending.is_empty() && self.fifo_drained(now) {
            for (address, data) in std::mem::take(&mut self.soft_pending) {
                if address == 0x1E0 {
                    if data & 1 != 0 {
                        if let Some(v) = self.intermediate.get_mut(&0x26) {
                            *v &= !1;
                        }
                    }
                    continue;
                }
                // 0x1D9 -> (flag index 0x10, bit 0x08, data index 0x16)
                self.irq_flags[1] |= 0x08;
                self.intermediate.insert(0x16, data);
            }
        }
        let slot = flag_slot(index).unwrap();
        let mut value = self.irq_flags[slot];
        if index == 0 && self.fifo_drained(now) {
            value |= 0x80;
        }
        value
    }
    pub fn irq_asserted(&mut self, now: u64) -> bool {
        let low = self.flags(0, now) & self.intermediate.get(&0x11).copied().unwrap_or(0);
        low != 0 || self.flags(0x10, now) & self.intermediate.get(&0x12).copied().unwrap_or(0) != 0
    }
    pub fn read(&mut self, off: u32, size: u32, now: u64) -> R<u32> {
        if size == 1 && off == 0 {
            return Ok(0x03 | if self.read_ready { 0x40 } else { 0 });
        }
        if size == 1 && off == 2 {
            if let Some(sel) = self.intermediate_selected {
                if flag_slot(sel).is_some() {
                    return Ok(self.flags(sel, now));
                }
                return match self.intermediate.get(&sel) {
                    Some(v) => Ok(*v),
                    None => bail!("Unknown MA intermediate register read {sel:#x}"),
                };
            }
            if !self.read_ready || !self.internal.contains_key(&self.packet_address) {
                bail!("Unknown MA internal register read {:#x}", self.packet_address);
            }
            self.read_ready = false;
            return Ok(self.internal[&self.packet_address]);
        }
        if (off, size) == (6, 1) && self.selected == Some(0x80) {
            let control = self.registers[&0x66];
            return Ok((if control & 0x01 != 0 { 0 } else { 0x01 }) | (if control & 0x10 != 0 { 0 } else { 0x02 })
                | (if control & 0x10 != 0 { 0x04 } else { 0 }));
        }
        let value = match self.selected.and_then(|s| self.registers.get(&s)) {
            Some(v) if off == 6 && size == 1 => *v,
            _ => bail!("Unknown external Co port read {off:#x}/{size}; selected={:?}", self.selected),
        };
        Ok(value)
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, now: u64) -> R<()> {
        if size != 1 || ![0, 2, 4, 6].contains(&off) || value > 0xFF {
            bail!("Unknown external Co port write {off:#x}/{size}");
        }
        if off == 6 && self.selected.is_none() {
            bail!("External Co data written without selected address");
        }
        if off == 0 {
            if value & 0x7F == 3 {
                self.read_mode = true;
                self.packet_address = 0;
                self.packet_shift = 0;
                self.packet_done = false;
                self.read_ready = false;
            } else if value & 0x7F == 0 {
                self.read_mode = false;
            }
            let index = value & 0x7F;
            self.intermediate_selected = if index > 0 && index <= 0x3F && index != 3 { Some(index) } else { None };
            if value == 0 {
                self.intermediate_selected = Some(0);
            }
            self.delayed = if index == 1 { Some((Field::Time, 0, 0)) } else { None };
        } else if off == 2 && self.delayed.is_some() {
            self.delayed_byte(value);
            self.intermediate.insert(1, value);
        } else if off == 2 && self.intermediate_selected.map_or(false, |s| flag_slot(s).is_some()) {
            let slot = flag_slot(self.intermediate_selected.unwrap()).unwrap();
            self.irq_flags[slot] &= !value;
        } else if off == 2 && self.intermediate_selected.is_some() {
            self.intermediate.insert(self.intermediate_selected.unwrap(), value);
        } else if off == 2 && self.read_mode {
            if !self.packet_done {
                self.packet_address |= (value & 0x7F) << self.packet_shift;
                self.packet_shift += 7;
                self.packet_done = value & 0x80 != 0;
            } else if value == 0x80 {
                self.read_ready = true;
            } else {
                bail!("Unknown MA read packet byte {value:#x} after address {:#x}", self.packet_address);
            }
        }
        if off == 4 {
            self.selected = Some(value);
        } else if off == 6 {
            self.registers.insert(self.selected.unwrap(), value);
        }
        if off == 2 {
            self.fifo_activity = now;
        }
        Ok(())
    }
}

pub struct AdieControl {
    values: Map,
}
impl AdieControl {
    pub fn new() -> Self {
        AdieControl { values: Map::new() }
    }
    pub fn read(&mut self, off: u32, size: u32, discarded: bool) -> R<u32> {
        if size != 4 {
            bail!("Unknown ADIE control read {off:#x}/{size}");
        }
        if off == 0xA34 && discarded {
            return Ok(0);
        }
        if off == 0xA04 {
            return Ok(self.values.get(&off).copied().unwrap_or(0)); // initial bits 0
        }
        bail!("Unknown ADIE control read {off:#x}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !((off == 0xA34 && value == 1) || (off == 0xA04 && value <= 0x3FFFF)) {
            bail!("Unknown ADIE control write {off:#x}={value:#x}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

impl Default for Field {
    fn default() -> Self {
        Field::Time
    }
}
crate::snap_enum!(Field { Time, Address, Data });
crate::snap_struct!(ExternalCo { irq_delay, irq_flags, fifo_activity, delayed, soft_pending, registers, intermediate,
                                 intermediate_selected, internal, read_mode, packet_address, packet_shift, packet_done,
                                 read_ready, selected });
crate::snap_struct!(AdieControl { values });
