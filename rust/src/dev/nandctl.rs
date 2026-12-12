//! NAND controller at 0x60000000 (guest 0xF9C00000), group-3 status and select word
//! (devices.py NANDStatus, NANDController, NANDSelectRegister).
use super::{Map, R};
use crate::bail;
use crate::nand::SparseNand;

/// Group-3 second-level PIC status bits 0..2 (0x80000488, cleared by writing ones to 0x80000414).
#[derive(Default)]
pub struct NandStatus {
    pub pending: u32,
}

pub const BUFFER_SIZE: usize = 0x210;

pub struct NandController {
    values: Map,
    pub image: SparseNand,
    sector_cursor: u32,
    pub buffer: Option<Vec<u8>>,
    write_buffer: Option<Vec<u8>>,
    write_coverage: Vec<bool>,
    pub sector_reads: u64,
    pub programs: u64,
    pub erases: u64,
}

impl NandController {
    pub const BASE: u32 = 0x6000_0000;
    pub fn new(image: SparseNand) -> Self {
        NandController {
            values: [(0x31C, 0), (0x328, 0), (0x330, 0), (0x320, 0xADBC)].into_iter().collect(),
            image,
            sector_cursor: 0,
            buffer: None,
            write_buffer: None,
            write_coverage: vec![false; BUFFER_SIZE],
            sector_reads: 0,
            programs: 0,
            erases: 0,
        }
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        let o = off as usize;
        if o < BUFFER_SIZE {
            let n = size as usize;
            match &self.buffer {
                Some(b) if matches!(size, 1 | 2 | 4) && o % n == 0 && o + n <= BUFFER_SIZE => {
                    let mut v = 0u32;
                    for i in 0..n {
                        v |= (b[o + i] as u32) << (8 * i);
                    }
                    return Ok(v);
                }
                _ => bail!("NAND buffer read {off:#x}/{size} without a modeled sector read"),
            }
        }
        match self.values.get(&off) {
            Some(v) if size == 4 => Ok(*v),
            _ => bail!("Unknown NAND controller read {off:#x}/{size}"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, status: &mut NandStatus) -> R<()> {
        let o = off as usize;
        if o < BUFFER_SIZE {
            let n = size as usize;
            if !matches!(size, 1 | 2 | 4) || o % n != 0 || o + n > BUFFER_SIZE {
                bail!("Unsupported NAND buffer write {off:#x}/{size}");
            }
            let wb = self.write_buffer.get_or_insert_with(|| vec![0xFF; BUFFER_SIZE]);
            for i in 0..n {
                wb[o + i] = (value >> (8 * i)) as u8;
                self.write_coverage[o + i] = true;
            }
            self.buffer = Some(wb.clone());
            return Ok(());
        }
        if size != 4 || off % 4 != 0 || !(0x300..0x400).contains(&off) {
            bail!("Unknown NAND controller write {off:#x}/{size}");
        }
        if off == 0x304 {
            if value > 7 {
                bail!("Unmodeled NAND image command {value:#x}");
            }
            if value == 3 || value == 4 {
                let address = match self.values.get(&0x300) {
                    Some(a) => *a,
                    None => bail!("NAND mutation before an address was written"),
                };
                if value == 4 {
                    if address % (64 << 9) != 0 {
                        bail!("NAND erase address must start a block");
                    }
                    self.image.erase_block(address >> 15).map_err(super::Unsupported)?;
                    self.erases += 1;
                } else {
                    if address & 0x1FF != 0 || !self.write_coverage[..512].iter().all(|c| *c) {
                        bail!("NAND program requires zero column and 512 initialized data bytes");
                    }
                    let data = self.write_buffer.clone().unwrap();
                    self.image.program_sector(address >> 9, self.sector_cursor, &data).map_err(super::Unsupported)?;
                    self.programs += 1;
                    self.sector_cursor += 1;
                }
                self.write_buffer = None;
                self.write_coverage.iter_mut().for_each(|c| *c = false);
                self.values.insert(0x308, 0);
                status.pending |= 0x1;
            }
            if value == 6 {
                self.values.insert(0x308, 0);
            }
            if value == 7 {
                self.sector_cursor = 0;
                self.write_buffer = None;
                self.write_coverage.iter_mut().for_each(|c| *c = false);
            }
            if value == 1 {
                let address = match self.values.get(&0x300) {
                    Some(a) => *a,
                    None => bail!("NAND sector read before an address was written"),
                };
                if address & 0x1FF != 0 {
                    bail!("NAND sector read with nonzero column");
                }
                self.buffer = Some(self.image.read_sector(address >> 9, self.sector_cursor).map_err(super::Unsupported)?);
                self.sector_cursor += 1;
                self.values.insert(0x308, 0);
                self.sector_reads += 1;
            }
            if value == 2 {
                let address = match self.values.get(&0x300) {
                    Some(a) => *a,
                    None => bail!("NAND word read before an address was written"),
                };
                let word = self.image.read_oob_word(address >> 9, address & 0x1FF).map_err(super::Unsupported)?;
                self.values.insert(0x324, word);
                self.values.insert(0x308, 0);
            }
            if value != 0 {
                status.pending |= 0x2;
            }
            return Ok(());
        }
        if off == 0x300 {
            self.sector_cursor = 0;
        }
        self.values.insert(off, value);
        Ok(())
    }
}

/// 7-bit NAND select word at 0x80000380; a rising bit 3 raises status bit 1.
pub struct NandSelect {
    pub value: u32,
}
impl NandSelect {
    pub fn read(&mut self, size: u32) -> R<u32> {
        if size != 4 {
            bail!("Unsupported NAND select read size {size}");
        }
        Ok(self.value)
    }
    pub fn write(&mut self, size: u32, value: u32, status: &mut NandStatus) -> R<()> {
        if size != 4 || value & !0x7F != 0 {
            bail!("Unexpected NAND select write {value:#x}/{size}");
        }
        if value & 0x8 != 0 && self.value & 0x8 == 0 {
            status.pending |= 0x2;
        }
        self.value = value;
        Ok(())
    }
}

crate::snap_struct!(NandStatus { pending });
crate::snap_struct!(NandController { values, image, sector_cursor, buffer, write_buffer, write_coverage, sector_reads,
                                     programs, erases });
crate::snap_struct!(NandSelect { value });
