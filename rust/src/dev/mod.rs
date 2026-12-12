//! Device models ported from emulator/devices.py (ui-fastpath profile values built in).
//!
//! Every model keeps the Python semantics: an access outside what the guest was seen to do
//! returns `Unsupported` (UnsupportedRegister in Python) and stops the run.

pub mod clock;
pub mod dsp;
pub mod extco;
pub mod i2c;
pub mod nandctl;
pub mod pic;
pub mod sbi;
pub mod btsoc;
pub mod sdcard;
pub mod uartdm;
pub mod uicc;
pub mod uim;
pub mod usb;
pub mod video;

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Unsupported(pub String);
pub type R<T> = Result<T, Unsupported>;

#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => { return Err($crate::dev::Unsupported(format!($($t)*))) };
}

pub type Map = HashMap<u32, u32>;

/// Guest memory for device models: physical access (DMA, shared DSP memory) and reads through
/// the guest page tables (run.py guest_bytes / instruction_physical).
pub trait GuestMem {
    fn read_phys(&mut self, address: u32, n: usize) -> R<Vec<u8>>;
    fn write_phys(&mut self, address: u32, data: &[u8]) -> R<()>;
    fn translate(&mut self, virtual_address: u32) -> R<u32>;
    fn read_virt(&mut self, address: u32, n: usize) -> R<Vec<u8>>;
}

pub fn map_of(pairs: &[(u32, u32)]) -> Map {
    pairs.iter().copied().collect()
}

/// Shared extra register windows checked first by several banks (Python `windows` tuples).
pub const W_RXFE: u8 = 1;
pub const W_DL: u8 = 2;
pub const W_SBI: u8 = 4;

pub struct Windows {
    pub rxfe: clock::RxfeLatches,
    pub dl: clock::RxfeLatches,
    pub sbi: clock::SbiHwRequestEnable,
}

impl Windows {
    pub fn new() -> Self {
        Windows {
            rxfe: clock::RxfeLatches::new(0, clock::RXFE_WINDOWS, clock::RXFE_EXCLUDED),
            dl: clock::RxfeLatches::new(0, clock::WCDMA_DL_WINDOWS, &[]),
            sbi: clock::SbiHwRequestEnable::default(),
        }
    }

    pub fn read(&mut self, mask: u8, address: u32, size: u32) -> Option<R<u32>> {
        if mask & W_RXFE != 0 && self.rxfe.owns(address) {
            return Some(self.rxfe.read(address, size));
        }
        if mask & W_DL != 0 && self.dl.owns(address) {
            return Some(self.dl.read(address, size));
        }
        if mask & W_SBI != 0 && self.sbi.owns(address) {
            return Some(self.sbi.read(address, size));
        }
        None
    }

    pub fn write(&mut self, mask: u8, address: u32, size: u32, value: u32) -> Option<R<()>> {
        if mask & W_RXFE != 0 && self.rxfe.owns(address) {
            return Some(self.rxfe.write(address, size, value));
        }
        if mask & W_DL != 0 && self.dl.owns(address) {
            return Some(self.dl.write(address, size, value));
        }
        if mask & W_SBI != 0 && self.sbi.owns(address) {
            return Some(self.sbi.write(address, size, value));
        }
        None
    }

    pub fn owns(&self, mask: u8, address: u32) -> bool {
        mask & W_RXFE != 0 && self.rxfe.owns(address)
            || mask & W_DL != 0 && self.dl.owns(address)
            || mask & W_SBI != 0 && self.sbi.owns(address)
    }
}

crate::snap_struct!(Windows { rxfe, dl, sbi });
