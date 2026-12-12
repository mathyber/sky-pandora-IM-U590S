//! UIMInitializationRegisters (0x80004000): finite full writes from uim_dev_init, no card
//! (uim_no_card), status word 0x0C; the SBI hardware-request window is checked first.
use super::{Windows, R, W_SBI};
use crate::bail;

pub struct Uim {
    pub writes: u64,
    pub status_reads: u64,
}
impl Uim {
    pub const BASE: u32 = 0x8000_4000;
    const OFFSETS: [u32; 14] = [0x100, 0x104, 0x108, 0x110, 0x114, 0x118, 0x11C, 0x128, 0x12C, 0x130, 0x134, 0x138, 0x13C, 0x120];
    pub fn new() -> Self {
        Uim { writes: 0, status_reads: 0 }
    }
    pub fn read(&mut self, w: &mut Windows, off: u32, size: u32) -> R<u32> {
        if let Some(r) = w.read(W_SBI, Self::BASE + off, size) {
            return r;
        }
        if (off, size) == (0x108, 4) {
            self.status_reads += 1;
            return Ok(0x0C);
        }
        bail!("Unknown UIM read {off:#x}/{size}; no status or readback modeled")
    }
    pub fn write(&mut self, w: &mut Windows, off: u32, size: u32, value: u32) -> R<()> {
        if let Some(r) = w.write(W_SBI, Self::BASE + off, size, value) {
            return r;
        }
        if size != 4 || !Self::OFFSETS.contains(&off) {
            bail!("Unknown UIM initialization write {off:#x}/{size}");
        }
        let _ = value;
        self.writes += 1;
        Ok(())
    }
}

crate::snap_struct!(Uim { writes, status_reads });
