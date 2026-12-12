//! UART1DM at 0x48000000 (virtual 0xF9A00000): the Bluetooth controller's HCI port
//! (docs/BLUETOOTH_RU.md). Register layout as in the public Qualcomm UARTDM driver
//! (Linux msm_serial_hs.h): MR1 +0, MR2 +4, CSR/SR +8, CR/MISR +0x10, IMR/ISR +0x14, IPR +0x18,
//! TFWR +0x1C, RFWR +0x20, HCR +0x24, DMRX +0x34, IRDA/RX_TOTAL_SNAP +0x38, DMEN +0x3C,
//! NCF_TX +0x40, BADR +0x44, TF/RF +0x70.
//!
//! Data go through the data mover (siors_dm_*): TX is a DMOV command into TF of NCF_TX bytes,
//! RX a command from RF of up to DMRX bytes that the driver ends with a flush after the stale
//! interrupt, reading the byte count from RX_TOTAL_SNAP. Model: bytes from the controller wait
//! until the receiver is enabled with a DMRX transfer and the stale event on; then they are
//! latched (count in RX_TOTAL_SNAP) and RXSTALE is raised. The flush copies them into the
//! command's destination. Interrupt: tramp 0x6E -> HAL 0x6F -> group 0x448 bit 0 -> vector 31.
use super::btsoc::BtSoc;
use super::R;
use crate::bail;
use std::collections::BTreeMap;

pub mod isr {
    pub const TXLEV: u32 = 0x01;
    pub const RXSTALE: u32 = 0x08;
    pub const RXLEV: u32 = 0x10;
    pub const TX_READY: u32 = 0x80;
}

pub struct UartDm {
    /// Configuration registers kept as written (MR1, MR2, CSR, IPR, TFWR, RFWR, HCR, IRDA, DMEN, BADR).
    regs: BTreeMap<u32, u32>,
    imr: u32,
    isr: u32,
    rx_enabled: bool,
    tx_enabled: bool,
    stale_enabled: bool,
    /// DMRX: bytes the current RX transfer may take (0 = no transfer armed).
    dmrx: u32,
    ncf_tx: u32,
    /// Bytes latched for the current RX transfer (RX_TOTAL_SNAP = their count).
    latched: Vec<u8>,
    snap: u32,
    pub soc: BtSoc,
    pub log: Vec<String>,
}

impl UartDm {
    pub const BASE: u32 = 0x4800_0000;
    /// TF (write) and RF (read) as data mover endpoints (physical).
    pub const FIFO: u32 = 0x4800_0070;
    pub const PIC_VECTOR: u32 = 31;
    pub const GROUP_WORD: u32 = 0x448;
    pub const GROUP_BIT: u32 = 1;
    const CONFIG: [u32; 10] = [0x00, 0x04, 0x08, 0x18, 0x1C, 0x20, 0x24, 0x38, 0x3C, 0x44];

    pub fn new() -> Self {
        UartDm { regs: BTreeMap::new(), imr: 0, isr: 0, rx_enabled: false, tx_enabled: false, stale_enabled: false,
                 dmrx: 0, ncf_tx: 0, latched: Vec::new(), snap: 0, soc: BtSoc::new(), log: Vec::new() }
    }
    pub fn fifo_address(a: u32) -> bool {
        (Self::FIFO..Self::FIFO + 0x10).contains(&a)
    }
    fn trace(&mut self, text: String) {
        if std::env::var_os("SKYEMU_UARTDM_TRACE").is_some() {
            eprintln!("uartdm: {text}");
        }
        self.log.push(text);
    }
    pub fn irq_pending(&self) -> bool {
        self.isr & self.imr != 0
    }
    pub fn read(&mut self, off: u32, size: u32, pc: u32) -> R<u32> {
        let v = match off {
            0x08 => 0x0C, // SR: TXRDY | TXEMT (TX drains at once), no RX errors
            0x10 => self.isr & self.imr, // MISR
            0x14 => self.isr,
            0x38 => self.snap, // RX_TOTAL_SNAP
            _ => bail!("Unknown UART1DM read {off:#x}/{size}"),
        };
        self.trace(format!("read  {off:#04x}/{size} -> {v:#x} pc {pc:#x}"));
        Ok(v)
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, pc: u32) -> R<()> {
        self.trace(format!("write {off:#04x}/{size} = {value:#x} pc {pc:#x}"));
        match off {
            0x10 => self.command(value)?,
            0x14 => self.imr = value,
            0x34 => {
                // A new RX transfer: the byte count starts again.
                self.dmrx = value;
                self.latched.clear();
                self.snap = 0;
            }
            0x40 => self.ncf_tx = value,
            o if Self::CONFIG.contains(&o) => {
                self.regs.insert(o, value);
            }
            _ => bail!("Unknown UART1DM write {off:#x}/{size}={value:#x}"),
        }
        Ok(())
    }
    fn command(&mut self, value: u32) -> R<()> {
        if value & !0x7FF != 0 {
            bail!("UART1DM CR {value:#x}: unknown bits");
        }
        match value & 0xF {
            0 => {}
            1 => self.rx_enabled = true,
            2 => self.rx_enabled = false,
            4 => self.tx_enabled = true,
            8 => self.tx_enabled = false,
            v => bail!("UART1DM CR {value:#x}: enable bits {v:#x}"),
        }
        match value & 0xF0 {
            0x00 => {}
            0x10 => {
                // RESET_RX
                self.latched.clear();
                self.snap = 0;
                self.isr &= !(isr::RXSTALE | isr::RXLEV);
            }
            0x20 => self.isr &= !(isr::TX_READY | isr::TXLEV), // RESET_TX
            0x30 | 0x40 => {}                                  // RESET_ERR, RESET_BREAK_INT
            0x50 => self.soc.line_break(true),                 // START_BREAK
            0x60 => self.soc.line_break(false),                // STOP_BREAK
            0x80 => self.isr &= !isr::RXSTALE,                 // RESET_STALE_INT
            0xD0 | 0xE0 => {}                                  // RFR low / high (flow control line)
            c => bail!("UART1DM CR {value:#x}: channel command {c:#x}"),
        }
        match value & 0x700 {
            0x000 | 0x100 => {}                          // CR_PROT_EN
            0x300 => self.isr &= !isr::TX_READY,         // RESET_TX_READY
            0x500 => self.stale_enabled = true,          // ENA_STALE_EVT
            0x600 => self.stale_enabled = false,         // DIS_STALE_EVT
            g => bail!("UART1DM CR {value:#x}: general command {g:#x}"),
        }
        self.poll_rx();
        Ok(())
    }
    /// Controller bytes enter the armed RX transfer; the stale event raises RXSTALE.
    pub fn poll_rx(&mut self) {
        if !self.rx_enabled || self.dmrx == 0 || self.soc.out.is_empty() || self.isr & isr::RXSTALE != 0 {
            return;
        }
        let room = (self.dmrx as usize).saturating_sub(self.latched.len());
        let n = room.min(self.soc.out.len());
        let bytes: Vec<u8> = self.soc.out.drain(..n).collect();
        self.latched.extend_from_slice(&bytes);
        self.snap = self.latched.len() as u32;
        if self.stale_enabled {
            self.isr |= isr::RXSTALE;
        }
    }
    /// Data mover TX into TF: the first NCF_TX bytes of the command data go to the controller.
    pub fn transmit(&mut self, data: &[u8]) -> R<()> {
        if !self.tx_enabled {
            bail!("UART1DM data mover TX while the transmitter is off");
        }
        let n = (self.ncf_tx as usize).min(data.len());
        let bytes = data[..n].to_vec();
        self.ncf_tx -= n as u32;
        self.soc.receive(&bytes);
        if self.ncf_tx == 0 {
            self.isr |= isr::TX_READY | isr::TXLEV;
        }
        self.poll_rx();
        Ok(())
    }
    /// RX transfer end (data mover flush, or full DMRX): the latched bytes, word padded.
    pub fn take_rx(&mut self) -> Vec<u8> {
        let mut bytes = std::mem::take(&mut self.latched);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes
    }
}

crate::snap_struct!(UartDm { regs, imr, isr, rx_enabled, tx_enabled, stale_enabled, dmrx, ncf_tx, latched, snap, soc, log });
