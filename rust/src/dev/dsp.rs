//! QDSP / mDSP control words and their abstract handshakes, I2C control latches and the clock
//! reset latches (devices.py QDSPControl, MDSPControl, I2CControllerRegisters, ClockResetControl).
use super::{GuestMem, Map, R};
use crate::bail;

pub struct Qdsp {
    reset_seen: bool,
    boot_configured: bool,
    pub boot_pending: bool,
}
impl Qdsp {
    pub const BASE: u32 = 0x70C0_0000;
    const BOOT_READY_ADDRESS: u32 = 0x7020_402C;
    pub fn new() -> Self {
        Qdsp { reset_seen: false, boot_configured: false, boot_pending: false }
    }
    pub fn write_arm_control(&mut self, off: u32, size: u32, pc: u32) -> R<()> {
        let ok = match off {
            0xA38 => pc == 0x00C0_30EA || pc == 0x008E_503E,
            0xA3C => pc == 0x00C0_310C,
            _ => false,
        };
        if size != 4 || !ok {
            bail!("Unsupported QDSP ARM control write {off:#x}/{size} at {pc:#x}");
        }
        Ok(())
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        bail!("Unknown QDSP control read {off:#x}/{size}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 4 || !(off == 0 || off == 0x10) {
            bail!("Unknown QDSP control write {off:#x}/{size}");
        }
        if off == 0 {
            match value {
                1 => {
                    self.reset_seen = true;
                    self.boot_configured = false;
                    self.boot_pending = false;
                }
                0 => {
                    if !self.reset_seen || !self.boot_configured {
                        bail!("QDSP boot release without captured reset/config sequence");
                    }
                    self.boot_pending = true;
                    self.reset_seen = false;
                }
                _ => bail!("Unsupported QDSP boot control {value:#x}"),
            }
        } else {
            if value != 0x3FB || !self.reset_seen {
                bail!("Unsupported QDSP boot configuration {value:#x} or sequence");
            }
            self.boot_configured = true;
        }
        Ok(())
    }
    /// Image 0 boot completion: request 0xFFFF at 0x7020402C becomes 0 (run.py qdsp_boot_profile).
    pub fn service_boot(&mut self, mem: &mut dyn GuestMem) -> R<()> {
        if !self.boot_pending {
            return Ok(());
        }
        let word = |b: Vec<u8>| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let context = word(mem.read_virt(0x05F1_7C1C, 4)?);
        let pointer = word(mem.read_virt(context.wrapping_add(0x3A0), 4)?);
        let image = word(mem.read_virt(0x0321_CCF4, 4)?);
        let physical = mem.translate(pointer)?;
        if image != 0 || physical != Self::BOOT_READY_ADDRESS {
            bail!("Unsupported QDSP boot profile image={image} virtual={pointer:#x} physical={physical:#x}");
        }
        let raw = mem.read_phys(Self::BOOT_READY_ADDRESS, 2)?;
        let before = u16::from_le_bytes([raw[0], raw[1]]);
        if before != 0xFFFF && before != 0 {
            bail!("Unknown QDSP boot-ready request {before:#x}");
        }
        if before == 0xFFFF {
            mem.write_phys(Self::BOOT_READY_ADDRESS, &[0, 0])?;
        }
        self.boot_pending = false;
        Ok(())
    }
}

pub struct Mdsp {
    pub sync_pending: bool,
    pub irq_pending: bool,
    pub irqs: u64,
    pub mailbox_pending: bool,
    held: bool,
    pub start_pending: bool,
}
const READY_ADDRESS: u32 = 0x9120_0024;
const MAILBOX_FLAG: u32 = 0x9120_00B4;
const MODULE_REQUEST: u32 = 0x9140_035C;
const MODULE_ENABLED: u32 = 0x9140_0384;
const GSM_READY: u32 = 0x9120_33F8;
const WCDMA_READY: u32 = 0x9100_0BBC;
const SHARED_TABLE: u32 = 0x0598_59BC;

impl Mdsp {
    pub const BASE: u32 = 0x91C0_0000;
    pub const PIC_VECTOR: u32 = 15;
    pub fn new() -> Self {
        Mdsp { sync_pending: false, irq_pending: false, irqs: 0, mailbox_pending: false, held: false, start_pending: false }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        bail!("Unknown mDSP control read {off:#x}/{size}")
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if (off, size, value) == (0x04, 4, 1) {
            self.sync_pending = true; // sync_done
            return Ok(());
        }
        if (off, size) == (0x08, 4) && value & 0xFFFF == 0 {
            self.mailbox_pending = value & 0x8000_0000 != 0;
            return Ok(());
        }
        if (off, size) != (0, 4) || !(value == 3 || value == 2) {
            bail!("Unsupported mDSP control write {off:#x}/{size} = {value:#x}");
        }
        if value == 3 {
            self.held = true;
        } else if self.held {
            self.held = false;
            self.start_pending = true; // ack value 1
        }
        Ok(())
    }
    pub fn service_start(&mut self, mem: &mut dyn GuestMem) -> R<()> {
        if self.start_pending {
            mem.write_phys(READY_ADDRESS, &1u16.to_le_bytes())?;
            self.start_pending = false;
        }
        Ok(())
    }
    pub fn service_mailbox(&mut self, mem: &mut dyn GuestMem) -> R<()> {
        if !self.mailbox_pending {
            return Ok(());
        }
        let raw = mem.read_phys(MAILBOX_FLAG, 2)?;
        let before = u16::from_le_bytes([raw[0], raw[1]]);
        if ![0, 1, 4, 5].contains(&before) {
            bail!("Unknown mDSP mailbox flag {before:#x}");
        }
        if before != 0 {
            mem.write_phys(MAILBOX_FLAG, &[0, 0])?;
        }
        if before == 1 {
            let mask = mem.read_phys(MODULE_REQUEST, 4)?;
            mem.write_phys(MODULE_ENABLED, &mask)?;
            self.irq_pending = true;
            let m = u32::from_le_bytes([mask[0], mask[1], mask[2], mask[3]]);
            if m & 0x20 != 0 {
                mem.write_phys(GSM_READY, &1u16.to_le_bytes())?;
            }
            if m & 0x40 != 0 {
                mem.write_phys(WCDMA_READY, &1u16.to_le_bytes())?;
            }
        }
        self.mailbox_pending = false;
        Ok(())
    }
    pub fn service_sync(&mut self, mem: &mut dyn GuestMem) -> R<()> {
        if !self.sync_pending {
            return Ok(());
        }
        let word = |b: Vec<u8>| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let table = word(mem.read_phys(SHARED_TABLE, 4)?);
        let pointer = word(mem.read_phys(table.wrapping_add(0x10C), 4)?);
        if !(0xFBD0_0000..0xFC90_0000).contains(&pointer) {
            bail!("mDSP shared pointer {pointer:#x} outside the DSP bank window");
        }
        mem.write_phys(pointer - 0x6AD0_0000, &1u16.to_le_bytes())?;
        self.irq_pending = true;
        self.sync_pending = false;
        Ok(())
    }
}

/// I2CControllerRegisters at 0x30030000: halfword latches 8 and 0xA, initial 0.
pub struct I2cControl {
    values: Map,
}
impl I2cControl {
    pub const BASE: u32 = 0x3003_0000;
    pub fn new() -> Self {
        I2cControl { values: [(8, 0), (0xA, 0)].into_iter().collect() }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        match self.values.get(&off) {
            Some(v) if size == 2 => Ok(*v),
            _ => bail!("Unknown I2C control read {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size != 2 || !(off == 8 || off == 0xA) || value > 0xFFFF {
            bail!("Unknown I2C control write {off:#x}/{size}");
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// ClockResetControl latch (0x80000008 / 0x8000000C), initial 0.
pub struct Latch {
    pub value: u32,
}
impl Latch {
    pub fn read(&mut self, size: u32) -> R<u32> {
        if size != 4 {
            bail!("Unknown clock reset word");
        }
        Ok(self.value)
    }
    pub fn write(&mut self, size: u32, value: u32) -> R<()> {
        if size != 4 {
            bail!("Unsupported clock reset write");
        }
        self.value = value;
        Ok(())
    }
}

crate::snap_struct!(Qdsp { reset_seen, boot_configured, boot_pending });
crate::snap_struct!(Mdsp { sync_pending, irq_pending, irqs, mailbox_pending, held, start_pending });
crate::snap_struct!(I2cControl { values });
crate::snap_struct!(Latch { value });
