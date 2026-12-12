//! Hardware I2C master write log, TSC2007 slave, passive bit-bang decoder and the dot-LED matrix
//! (devices.py I2CMasterWrites, i2c_slaves.py, i2c_trace.py, led_matrix.py).
use super::R;
use crate::bail;
use std::collections::HashMap;

/// I2CMasterWrites: only the validation part matters for the guest.
#[derive(Default)]
pub struct I2cMaster {
    open: bool,
}
impl I2cMaster {
    pub fn write(&mut self, size: u32, value: u32) -> R<()> {
        if size != 4 || value & !0x3FF != 0 {
            bail!("Unsupported I2C WRITE_DATA {value:#x}/{size}");
        }
        if value & 0x100 != 0 {
            self.open = true;
        } else if !self.open {
            bail!("I2C data byte {:#x} without an address byte", value & 0xFF);
        }
        if value & 0x200 != 0 {
            self.open = false;
        }
        Ok(())
    }
}

pub struct Tsc2007 {
    result: u32,
    function: u32,
    /// (x, y, z1, z2) while a touch is held.
    pub touch: Option<[u32; 4]>,
}
impl Tsc2007 {
    pub const ADDRESS: u32 = 0x48;
    pub fn press(&mut self, x: u32, y: u32, z1: u32, z2: u32) {
        self.touch = Some([x, y, z1, z2]);
    }
    pub fn release(&mut self) {
        self.touch = None;
    }
    fn byte(&self, index: u32) -> u32 {
        let result = match (self.touch, self.function) {
            (Some(t), f @ 0xC..=0xF) => t[(f - 0xC) as usize],
            _ => self.result,
        };
        if index % 2 == 0 { result >> 4 } else { (result & 0xF) << 4 }
    }
}

pub struct I2cBus {
    pub tsc: Tsc2007,
    /// (next byte index, reads left after LAST_BYTE)
    active: Option<(u32, Option<u32>)>,
    target: bool,
    last_byte: Option<u32>,
}
impl I2cBus {
    pub fn new() -> Self {
        I2cBus { tsc: Tsc2007 { result: 0, function: 0, touch: None }, active: None, target: false, last_byte: None }
    }
    pub fn on_write(&mut self, value: u32) -> R<()> {
        let byte = value & 0xFF;
        if value & 0x100 != 0 {
            let known = byte >> 1 == Tsc2007::ADDRESS;
            self.active = if known && byte & 1 != 0 { Some((0, None)) } else { None };
            self.target = known && byte & 1 == 0;
            return Ok(());
        }
        if let Some((index, left)) = self.active {
            if value != 0x200 {
                bail!("I2C write {value:#x} during an open read");
            }
            if left.is_some() {
                bail!("Second I2C LAST_BYTE during one read");
            }
            self.active = Some((index, Some(2)));
            return Ok(());
        }
        if self.target {
            self.tsc.function = byte >> 4;
        }
        Ok(())
    }
    pub fn status_bits(&self) -> u32 {
        if self.active.is_some() { 0x2 } else { 0 }
    }
    pub fn read_data(&mut self) -> R<u32> {
        let Some((index, left)) = self.active else {
            return match self.last_byte.take() {
                Some(v) => Ok(v),
                None => bail!("I2C READ_DATA without an open read to a modeled slave"),
            };
        };
        let value = self.tsc.byte(index);
        let left = left.map(|l| l - 1);
        self.active = if left == Some(0) { None } else { Some((index + 1, left)) };
        self.last_byte = if self.active.is_none() { Some(value) } else { None };
        Ok(value)
    }
}

/// Passive I2C edge decoder; finished transactions go to `finished`.
#[derive(Default)]
pub struct I2cTrace {
    previous: Option<(bool, bool)>,
    active: Option<Vec<u8>>,
    bits: Vec<bool>,
    pub finished: Vec<Vec<u8>>,
}
impl I2cTrace {
    fn finish(&mut self) {
        if let Some(bytes) = self.active.take() {
            self.finished.push(bytes);
        }
        self.bits.clear();
    }
    pub fn observe(&mut self, scl: bool, sda: bool) {
        let current = (scl, sda);
        let previous = self.previous.replace(current);
        let Some(previous) = previous else { return };
        if previous.0 && current.0 && previous.1 != current.1 {
            if !current.1 {
                self.finish();
                self.active = Some(Vec::new());
                self.bits.clear();
            } else {
                self.finish();
            }
            return;
        }
        if self.active.is_some() && !previous.0 && current.0 {
            self.bits.push(current.1);
            if self.bits.len() == 9 {
                let value = self.bits[..8].iter().enumerate().fold(0u8, |v, (i, b)| v | (*b as u8) << (7 - i));
                let a = self.active.as_mut().unwrap();
                if a.len() < 256 {
                    a.push(value);
                }
                self.bits.clear();
            }
        }
    }
}

/// Passive RGB dot-LED driver under the screen (bus 6, address byte 0xE8).
#[derive(Default)]
pub struct LedMatrix {
    registers: HashMap<(u8, u8), u8>,
    page: u8,
    pub frame_count: u64,
}
fn led_register(colour: u32, led: u32) -> u8 {
    if led <= 20 {
        (3 + led + 7 * colour + 16 * (led / 5)) as u8
    } else {
        (0x59 + 7 * colour + 2 * (led - 21)) as u8
    }
}
impl LedMatrix {
    pub fn transaction(&mut self, data: &[u8]) {
        if data.len() < 3 || data[0] != 0xE8 {
            return;
        }
        let address = data[1] & 0x7F;
        if address == 0x01 {
            self.page = data[2];
        } else {
            for (offset, value) in data[2..].iter().enumerate() {
                self.registers.insert((self.page, (address + offset as u8) & 0x7F), *value);
            }
        }
        if address == 0x07 && self.page != 1 {
            self.frame_count += 1;
        }
    }
    pub fn colours(&self) -> Vec<[u8; 3]> {
        (0..23)
            .map(|led| {
                let mut c = [0u8; 3];
                for (i, v) in c.iter_mut().enumerate() {
                    *v = self.registers.get(&(1, led_register(i as u32, led))).copied().unwrap_or(0);
                }
                c
            })
            .collect()
    }
}

crate::snap_struct!(I2cMaster { open });
crate::snap_struct!(Tsc2007 { result, function, touch });
crate::snap_struct!(I2cBus { tsc, active, target, last_byte });
crate::snap_struct!(I2cTrace { previous, active, bits, finished });
crate::snap_struct!(LedMatrix { registers, page, frame_count });
