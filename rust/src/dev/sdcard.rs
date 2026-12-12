//! Invented SD memory card behind the SDCC controller (option `--sd-card`, a hypothesis;
//! docs/SD_CARD_RU.md). SD Physical Layer 2.0 command set, SDSC (byte addresses, CSD v1),
//! 1 GiB. No SDIO: CMD5 / CMD52 / CMD53 get no response, as from a memory-only card.
//!
//! Data: blocks read from an optional host image (read-only) under an in-memory overlay that
//! takes every write; the overlay goes into snapshots, the host file is never written. Without
//! an image the card is freshly formatted: one FAT16 partition (`formatted_block`).
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

pub const BLOCK: usize = 512;
/// 1 GiB: CSD v1 with READ_BL_LEN 9, C_SIZE_MULT 7, C_SIZE 4095.
pub const CAPACITY: u64 = 1 << 30;
const RCA: u32 = 0x0001;
/// OCR: 2.7–3.6 V window; bit 31 = power-up done; CCS (bit 30) stays 0 (SDSC).
const OCR_WINDOW: u32 = 0x00FF_8000;

/// Card state (SD spec CURRENT_STATE in R1).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum State {
    #[default]
    Idle = 0,
    Ready = 1,
    Ident = 2,
    Stby = 3,
    Tran = 4,
    Data = 5,
    Rcv = 6,
}
crate::snap_enum!(State { Idle, Ready, Ident, Stby, Tran, Data, Rcv });

/// Response of one command.
pub enum Response {
    /// No response on the CMD line (the controller times out).
    None,
    /// 48-bit response: the 32-bit payload (R1, R3, R6, R7).
    Short(u32),
    /// 136-bit response (R2): bits 127..0 with the CRC byte in the low byte.
    Long(u128),
}

/// Data phase a command starts.
pub enum Transfer {
    None,
    /// Card to host: these bytes.
    Read(Vec<u8>),
    /// Host to card: bytes expected, written at this byte address.
    Write { address: u64, len: usize },
}

#[derive(Default)]
pub struct SdCard {
    pub state: State,
    /// Previous command was CMD55 (the next one is an application command).
    app: bool,
    block_len: u32,
    bus_width_4: bool,
    /// Written blocks (block number -> 512 bytes).
    overlay: BTreeMap<u32, Vec<u8>>,
    /// Host image (read only); None: blank card.
    image: Option<PathBuf>,
    /// Multiple-block read in progress (CMD18): next byte address.
    stream_address: Option<u64>,
    pub log: Vec<String>,
}

fn bits(value: &mut u128, high: u32, low: u32, field: u128) {
    let width = high - low + 1;
    let mask = ((1u128 << width) - 1) << low;
    *value = (*value & !mask) | ((field << low) & mask);
}

impl SdCard {
    pub fn new(image: Option<PathBuf>) -> Self {
        SdCard { block_len: BLOCK as u32, image, ..Default::default() }
    }

    /// CID: invented manufacturer 0x00, OEM "EM", product "SKYEM", rev 1.0, serial 1, 2026-12.
    fn cid() -> u128 {
        let mut c = 0u128;
        bits(&mut c, 127, 120, 0x00);
        bits(&mut c, 119, 104, u16::from_be_bytes(*b"EM") as u128);
        bits(&mut c, 103, 64, u64::from_be_bytes([0, 0, 0, b'S', b'K', b'Y', b'E', b'M']) as u128);
        bits(&mut c, 63, 56, 0x10);
        bits(&mut c, 55, 24, 1);
        bits(&mut c, 19, 8, (26 << 4) | 12);
        bits(&mut c, 0, 0, 1);
        c
    }

    /// CSD version 1.0 for 1 GiB, 25 MHz, 512-byte blocks.
    fn csd() -> u128 {
        let mut c = 0u128;
        bits(&mut c, 127, 126, 0);
        bits(&mut c, 119, 112, 0x0E); // TAAC 1 ms
        bits(&mut c, 103, 96, 0x32); // TRAN_SPEED 25 MHz
        bits(&mut c, 95, 84, 0x5B5); // CCC
        bits(&mut c, 83, 80, 9); // READ_BL_LEN 512
        bits(&mut c, 79, 79, 1); // READ_BL_PARTIAL
        bits(&mut c, 73, 62, 4095); // C_SIZE
        bits(&mut c, 61, 59, 7);
        bits(&mut c, 58, 56, 6);
        bits(&mut c, 55, 53, 7);
        bits(&mut c, 52, 50, 6);
        bits(&mut c, 49, 47, 7); // C_SIZE_MULT
        bits(&mut c, 46, 46, 1); // ERASE_BLK_EN
        bits(&mut c, 45, 39, 0x7F); // SECTOR_SIZE
        bits(&mut c, 28, 26, 2); // R2W_FACTOR
        bits(&mut c, 25, 22, 9); // WRITE_BL_LEN 512
        bits(&mut c, 0, 0, 1);
        c
    }

    /// SCR: SD 2.0 (SD_SPEC 2), bus widths 1 and 4, security none.
    fn scr() -> Vec<u8> {
        vec![0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    }

    /// R1 card status for the current state.
    fn status(&self) -> u32 {
        let ready = if matches!(self.state, State::Tran | State::Stby) { 1 << 8 } else { 0 };
        ((self.state as u32) << 9) | ready | if self.app { 1 << 5 } else { 0 }
    }

    /// Freshly formatted card: MBR with one FAT16 partition (type 0x06) from LBA 63, 32 KiB
    /// clusters, two FATs of 128 sectors, 512 root entries, volume label SKYEMU.
    pub fn formatted_block(n: u32) -> Vec<u8> {
        const START: u32 = 63;
        const TOTAL: u32 = (CAPACITY / BLOCK as u64) as u32;
        const SECTORS: u32 = TOTAL - START;
        const FAT: u32 = 128;
        let mut b = vec![0u8; BLOCK];
        let le16 = |b: &mut [u8], at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let le32 = |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let fat1 = START + 1;
        let root = fat1 + 2 * FAT;
        if n == 0 {
            // Partition entry 1: inactive, CHS left as the LBA-only marker values.
            b[0x1BE + 1..0x1BE + 4].copy_from_slice(&[0x01, 0x01, 0x00]);
            b[0x1BE + 4] = 0x06;
            b[0x1BE + 5..0x1BE + 8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
            le32(&mut b, 0x1BE + 8, START);
            le32(&mut b, 0x1BE + 12, SECTORS);
            b[510] = 0x55;
            b[511] = 0xAA;
        } else if n == START {
            b[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
            b[3..11].copy_from_slice(b"MSDOS5.0");
            le16(&mut b, 11, BLOCK as u16);
            b[13] = 64;
            le16(&mut b, 14, 1);
            b[16] = 2;
            le16(&mut b, 17, 512);
            b[21] = 0xF8;
            le16(&mut b, 22, FAT as u16);
            le16(&mut b, 24, 63);
            le16(&mut b, 26, 255);
            le32(&mut b, 28, START);
            le32(&mut b, 32, SECTORS);
            b[36] = 0x80;
            b[38] = 0x29;
            le32(&mut b, 39, 0x2026_1212);
            b[43..54].copy_from_slice(b"SKYEMU     ");
            b[54..62].copy_from_slice(b"FAT16   ");
            b[510] = 0x55;
            b[511] = 0xAA;
        } else if n == fat1 || n == fat1 + FAT {
            b[..4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        } else if n == root {
            b[..11].copy_from_slice(b"SKYEMU     ");
            b[11] = 0x08;
        }
        b
    }

    /// One 512-byte block (overlay, then image, then the formatted card).
    pub fn block(&self, n: u32) -> Vec<u8> {
        if let Some(b) = self.overlay.get(&n) {
            return b.clone();
        }
        let Some(path) = &self.image else {
            return Self::formatted_block(n);
        };
        let mut b = vec![0u8; BLOCK];
        if let Ok(mut f) = std::fs::File::open(path) {
            if f.seek(SeekFrom::Start(n as u64 * BLOCK as u64)).is_ok() {
                let _ = f.read(&mut b);
            }
        }
        b
    }
    fn read_bytes(&self, address: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut a = address;
        while out.len() < len {
            let block = self.block((a / BLOCK as u64) as u32);
            let start = (a % BLOCK as u64) as usize;
            let take = (BLOCK - start).min(len - out.len());
            out.extend_from_slice(&block[start..start + take]);
            a += take as u64;
        }
        out
    }
    /// Store host data (from the controller FIFO) at a byte address.
    pub fn write_bytes(&mut self, address: u64, data: &[u8]) {
        let mut a = address;
        let mut rest = data;
        while !rest.is_empty() {
            let n = (a / BLOCK as u64) as u32;
            let start = (a % BLOCK as u64) as usize;
            let take = (BLOCK - start).min(rest.len());
            let mut block = self.block(n);
            block[start..start + take].copy_from_slice(&rest[..take]);
            self.overlay.insert(n, block);
            a += take as u64;
            rest = &rest[take..];
        }
    }
    /// Next block of a CMD18 stream.
    pub fn stream_next(&mut self) -> Option<Vec<u8>> {
        let a = self.stream_address?;
        if a >= CAPACITY {
            return None;
        }
        self.stream_address = Some(a + self.block_len as u64);
        Some(self.read_bytes(a, self.block_len as usize))
    }

    fn note(&mut self, text: String) {
        if std::env::var_os("SKYEMU_SD_TRACE").is_some() {
            eprintln!("sd: {text}");
        }
        if self.log.len() < 4096 {
            self.log.push(text);
        }
    }

    /// Execute a command; returns the response and the data phase it starts.
    pub fn command(&mut self, index: u32, arg: u32) -> (Response, Transfer) {
        let app = std::mem::take(&mut self.app);
        let r1 = |s: &Self| Response::Short(s.status());
        let (response, transfer, what): (Response, Transfer, String) = match (app, index) {
            (_, 0) => {
                self.state = State::Idle;
                self.stream_address = None;
                (Response::None, Transfer::None, "GO_IDLE_STATE".into())
            }
            (false, 8) => (Response::Short(arg & 0xFFF), Transfer::None, format!("SEND_IF_COND {arg:#x}")),
            (_, 55) => {
                self.app = true;
                (Response::Short(self.status() | 1 << 5), Transfer::None, "APP_CMD".into())
            }
            (true, 41) => {
                if arg & OCR_WINDOW == 0 {
                    (Response::Short(OCR_WINDOW), Transfer::None, "SD_SEND_OP_COND inquiry".into())
                } else {
                    if self.state == State::Idle {
                        self.state = State::Ready;
                    }
                    (Response::Short(0x8000_0000 | OCR_WINDOW), Transfer::None, format!("SD_SEND_OP_COND {arg:#x} -> ready"))
                }
            }
            (false, 2) if self.state == State::Ready => {
                self.state = State::Ident;
                (Response::Long(Self::cid()), Transfer::None, "ALL_SEND_CID".into())
            }
            (false, 3) if matches!(self.state, State::Ident | State::Stby) => {
                self.state = State::Stby;
                (Response::Short(RCA << 16 | ((self.state as u32) << 9)), Transfer::None, format!("SEND_RELATIVE_ADDR -> {RCA:#06x}"))
            }
            (false, 9) => (Response::Long(Self::csd()), Transfer::None, "SEND_CSD".into()),
            (false, 10) => (Response::Long(Self::cid()), Transfer::None, "SEND_CID".into()),
            (false, 7) => {
                let selected = arg >> 16 == RCA;
                let r = r1(self);
                self.state = if selected { State::Tran } else { State::Stby };
                (r, Transfer::None, format!("SELECT_CARD {:#06x}", arg >> 16))
            }
            (false, 13) => (r1(self), Transfer::None, "SEND_STATUS".into()),
            (false, 16) => {
                self.block_len = arg;
                (r1(self), Transfer::None, format!("SET_BLOCKLEN {arg}"))
            }
            (true, 6) => {
                self.bus_width_4 = arg & 3 == 2;
                (r1(self), Transfer::None, format!("SET_BUS_WIDTH {}", if self.bus_width_4 { 4 } else { 1 }))
            }
            (true, 42) => (r1(self), Transfer::None, "SET_CLR_CARD_DETECT".into()),
            (true, 51) => (r1(self), Transfer::Read(Self::scr()), "SEND_SCR".into()),
            (true, 13) => (r1(self), Transfer::Read(vec![0u8; 64]), "SD_STATUS".into()),
            (false, 6) => {
                // SWITCH_FUNC: report only the default functions (no high speed).
                let mut status = vec![0u8; 64];
                status[1] = 0x01; // max current 1 mA... nominal
                status[13] = 0x01; // group 1 supports function 0
                (r1(self), Transfer::Read(status), format!("SWITCH_FUNC {arg:#x}"))
            }
            (false, 17) => {
                let data = self.read_bytes(arg as u64, self.block_len as usize);
                (r1(self), Transfer::Read(data), format!("READ_SINGLE_BLOCK {arg:#x}"))
            }
            (false, 18) => {
                self.stream_address = Some(arg as u64);
                let first = self.stream_next().unwrap_or_default();
                (r1(self), Transfer::Read(first), format!("READ_MULTIPLE_BLOCK {arg:#x}"))
            }
            (false, 24) | (false, 25) => (r1(self), Transfer::Write { address: arg as u64, len: self.block_len as usize },
                                          format!("WRITE_{} {arg:#x}", if index == 24 { "BLOCK" } else { "MULTIPLE_BLOCK" })),
            (false, 12) => {
                self.stream_address = None;
                (r1(self), Transfer::None, "STOP_TRANSMISSION".into())
            }
            // SDIO (CMD5, CMD52, CMD53), MMC CMD1 and anything else: no response.
            (_, i) => (Response::None, Transfer::None, format!("{}CMD{i} {arg:#x}: no response", if app { "A" } else { "" })),
        };
        self.note(what);
        (response, transfer)
    }
}

crate::snap_struct!(SdCard { state, app, block_len, bus_width_4, overlay, stream_address, log; skip image });
