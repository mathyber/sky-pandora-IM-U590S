//! UIMInitializationRegisters (0x80004000): finite full writes from uim_dev_init, no card
//! (uim_no_card), status word 0x0C; the SBI hardware-request window is checked first.
//!
//! Probe card (option `--uim-card`, off by default; docs/UIM_CARD_PROBE_RU.md). The block is the
//! legacy MSM UART at 0x80004100 (docs/UIM_NO_CARD_RU.md): SR +0x108, RF/TF +0x10C, CR +0x110.
//! Model: after a mode reset (CR 0xC0) the next RX enable (CR bit 0) puts an ATR into the RX FIFO.
//! Bytes written to TF are T=0 command headers; each header is logged and answered with
//! SW 6A 82 (file not found) without asking for data. The card is invented: no real subscriber
//! data, no authentication.
use super::{Windows, R, W_SBI};
use crate::bail;

/// Minimal ATR: direct convention, no interface bytes, no historical bytes (T=0 implied).
const PROBE_ATR: [u8; 2] = [0x3B, 0x00];

pub struct Uim {
    pub writes: u64,
    pub status_reads: u64,
    /// Probe card present (`--uim-card`).
    pub card: bool,
    /// ATR is sent at the next RX enable (armed by a mode reset).
    atr_armed: bool,
    rx: Vec<u8>,
    /// Bytes of the T=0 header being received.
    header: Vec<u8>,
    /// Command log ("ATR ...", "APDU ...").
    pub log: Vec<String>,
    /// IMR (+0x114 write) and RX watermark (+0x120).
    imr: u32,
    rfwr: u32,
}
impl Uim {
    pub const BASE: u32 = 0x8000_4000;
    const OFFSETS: [u32; 14] = [0x100, 0x104, 0x108, 0x110, 0x114, 0x118, 0x11C, 0x128, 0x12C, 0x130, 0x134, 0x138, 0x13C, 0x120];
    const SR: u32 = 0x108;
    const RF_TF: u32 = 0x10C;
    const CR: u32 = 0x110;
    const IMR_ISR: u32 = 0x114;
    const RFWR: u32 = 0x120;
    /// Vector 31 (bank 1 bit 6) from HAL_pic_Enable(0x6B); second level: group word 0x448 bit 1.
    pub const PIC_VECTOR: u32 = 31;
    pub const GROUP_WORD: u32 = 0x448;
    pub const GROUP_BIT: u32 = 2;
    /// Interrupt status (msm_serial.h): RXLEV 0x10 at the watermark, RXSTALE 0x08 for fewer bytes.
    fn isr(&self) -> u32 {
        if self.rx.is_empty() {
            0
        } else if self.rx.len() as u32 >= self.rfwr.max(1) {
            0x10
        } else {
            0x08
        }
    }
    pub fn irq_pending(&self) -> bool {
        self.card && self.isr() & self.imr != 0
    }
    pub fn new() -> Self {
        Uim { writes: 0, status_reads: 0, card: false, atr_armed: false, rx: Vec::new(), header: Vec::new(), log: Vec::new(), imr: 0, rfwr: 0 }
    }
    fn note(&mut self, text: String) {
        eprintln!("uim: {text}");
        self.log.push(text);
    }
    pub fn read(&mut self, w: &mut Windows, off: u32, size: u32) -> R<u32> {
        if let Some(r) = w.read(W_SBI, Self::BASE + off, size) {
            return r;
        }
        if (off, size) == (Self::SR, 4) {
            self.status_reads += 1;
            if !self.card {
                return Ok(0x0C);
            }
            // RXRDY (bit 0) while the RX FIFO holds bytes; TXRDY and TXEMT: TX always drained.
            return Ok(0x0C | if self.rx.is_empty() { 0 } else { 1 });
        }
        if self.card && (off, size) == (Self::IMR_ISR, 4) {
            return Ok(self.isr());
        }
        if self.card && (off, size) == (Self::CR, 4) {
            return Ok(self.isr() & self.imr); // MISR
        }
        if self.card && (off, size) == (Self::RF_TF, 4) {
            if self.rx.is_empty() {
                bail!("UIM RX FIFO read while empty");
            }
            return Ok(self.rx.remove(0) as u32);
        }
        bail!("Unknown UIM read {off:#x}/{size}; no status or readback modeled")
    }
    pub fn write(&mut self, w: &mut Windows, off: u32, size: u32, value: u32) -> R<()> {
        if let Some(r) = w.write(W_SBI, Self::BASE + off, size, value) {
            return r;
        }
        if self.card && (off, size) == (Self::RF_TF, 4) {
            self.writes += 1;
            self.transmit(value as u8);
            return Ok(());
        }
        if size != 4 || !Self::OFFSETS.contains(&off) {
            bail!("Unknown UIM initialization write {off:#x}/{size}");
        }
        self.writes += 1;
        if self.card {
            match off {
                Self::CR => self.command(value),
                Self::IMR_ISR => self.imr = value,
                Self::RFWR => self.rfwr = value,
                _ => {}
            }
        }
        Ok(())
    }
    fn command(&mut self, value: u32) {
        match value & 0xF0 {
            0xC0 => {
                self.atr_armed = true;
                self.rx.clear();
                self.header.clear();
            }
            0x10 if !self.atr_armed => self.rx.clear(),
            _ => {}
        }
        if value & 1 != 0 && self.atr_armed {
            self.atr_armed = false;
            self.rx.clear();
            self.rx.extend_from_slice(&PROBE_ATR);
            self.note(format!("ATR {}", hex(&PROBE_ATR)));
        }
    }
    /// One byte from the terminal: collect a T=0 header, answer 6A 82.
    fn transmit(&mut self, byte: u8) {
        // Assumption: single-wire I/O line, the UART receives its own byte back (echo).
        self.rx.push(byte);
        self.header.push(byte);
        if self.header.len() == 5 {
            let (ins, p3) = (self.header[1], self.header[4]);
            if Self::sends_data(ins) && p3 > 0 {
                // Procedure byte = INS: send all P3 data bytes.
                self.rx.push(ins);
                return;
            }
            let h = std::mem::take(&mut self.header);
            self.note(format!("APDU {} -> 6A 82", hex(&h)));
            self.rx.extend_from_slice(&[0x6A, 0x82]);
        } else if self.header.len() > 5 && self.header.len() == 5 + self.header[4] as usize {
            let h = std::mem::take(&mut self.header);
            self.note(format!("APDU {} | {} -> 6A 82", hex(&h[..5]), hex(&h[5..])));
            self.rx.extend_from_slice(&[0x6A, 0x82]);
        }
    }
    /// T=0 commands whose P3 bytes go to the card (ISO 7816-4 / TS 102 221 case 3 and 4).
    fn sends_data(ins: u8) -> bool {
        matches!(ins, 0xA4 | 0xD6 | 0xDC | 0xE2 | 0x20 | 0x24 | 0x26 | 0x28 | 0x2C | 0x88 | 0xC2 | 0x32 | 0x70 | 0x14 | 0x10 | 0xAA | 0xA2)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

crate::snap_struct!(Uim { writes, status_reads, card, atr_armed, rx, header, log, imr, rfwr });
