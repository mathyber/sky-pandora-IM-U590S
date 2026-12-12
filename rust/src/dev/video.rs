//! MDP and MDDI host windows (devices.py MDPRegisters, MDDIHostRegisters).
use super::{GuestMem, Map, R};
use crate::bail;
use std::collections::HashMap;

pub struct Mdp {
    bytes: HashMap<u32, u8>,
    debug_bus: Map,
    pub status: u32,
    pub irq_pending: bool,
    pub irqs: u64,
    pub scripts: u64,
}
impl Mdp {
    pub const PIC_VECTOR: u32 = 35;
    pub fn new() -> Self {
        // mdp_registers {0x00: 0, 0x20: 0, 0x1C: 0, 0x14: 0}; script_done modeled.
        let mut bytes = HashMap::new();
        for o in [0x00u32, 0x20, 0x1C, 0x14] {
            for i in 0..4 {
                bytes.insert(o + i, 0u8);
            }
        }
        Mdp { bytes, debug_bus: [(0x2C0, 0x3100_0000)].into_iter().collect(), status: 0, irq_pending: false, irqs: 0, scripts: 0 }
    }
    fn word(&self, rel: u32) -> u32 {
        (0..4).map(|i| (self.bytes.get(&(rel + i)).copied().unwrap_or(0) as u32) << (8 * i)).sum()
    }
    pub fn read(&mut self, offset: u32, size: u32) -> R<u32> {
        let rel = offset - 0xE00;
        if rel % size != 0 {
            bail!("Unaligned MDP read {offset:#x}/{size}");
        }
        if rel == 0x24 && (size == 2 || size == 4) {
            return Ok(self.status);
        }
        if (rel, size) == (0x40, 4) {
            if (0..4).any(|i| !self.bytes.contains_key(&i)) {
                bail!("MDP debug bus read before an index was selected");
            }
            let index = self.word(0);
            return match self.debug_bus.get(&index) {
                Some(v) => Ok(*v),
                None => bail!("Unknown MDP debug bus index {index:#x}"),
            };
        }
        let mut value = 0u32;
        for i in 0..size {
            match self.bytes.get(&(rel + i)) {
                Some(b) => value |= (*b as u32) << (8 * i),
                None => bail!("Unknown MDP register {offset:#x}/{size}"),
            }
        }
        Ok(value)
    }
    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> R<()> {
        let rel = offset - 0xE00;
        if rel % size != 0 {
            bail!("Unaligned MDP write {offset:#x}/{size}");
        }
        if (0x40..0x44).contains(&rel) {
            bail!("Unexpected MDP debug data write {offset:#x}/{size}");
        }
        if rel == 0x28 {
            self.status &= !value;
        }
        for i in 0..size {
            self.bytes.insert(rel + i, (value >> (8 * i)) as u8);
        }
        if rel == 0x04 && value & 1 != 0 {
            self.scripts += 1;
            self.status |= 0x2;
            self.irq_pending = self.word(0x20) & 0x2 != 0;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct VideoPacket {
    pub descriptor: u32,
    pub header: Vec<u8>,
    pub data_ptr: u32,
    pub payload: Vec<u8>,
}

pub struct Mddi {
    values: Map,
    client_registers: Map,
    pending_reads: Vec<(u32, u32)>,
    rev_write: Option<u32>,
    pub int_status: u32,
    link_active: bool,
    pub video_packet_count: u64,
    /// Recent video packets for a display (Python keeps the first 32768 for reports).
    pub video_packets: Vec<VideoPacket>,
    pub irqs: u64,
    pub list_delay: u64,
    pub short_list_delay: u64,
    pub completion_due: Option<u64>,
}


fn u16_at(b: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u32
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

impl Mddi {
    pub const PIC_VECTOR: u32 = 40;
    pub fn new() -> Self {
        Mddi {
            values: [(0x68, 0), (0x8C, 0x10), (0x30, 0), (0x58, 0)].into_iter().collect(),
            client_registers: [(0xBB, 0)].into_iter().collect(),
            pending_reads: Vec::new(),
            rev_write: None,
            int_status: 0,
            link_active: false,
            video_packet_count: 0,
            video_packets: Vec::new(),
            irqs: 0,
            list_delay: 5000,
            short_list_delay: 200,
            completion_due: None,
        }
    }
    pub fn complete_due(&mut self, now: u64) {
        if let Some(due) = self.completion_due {
            if now >= due {
                self.completion_due = None;
                self.int_status |= 0x8000;
            }
        }
    }
    pub fn irq_pending(&self) -> bool {
        self.int_status & self.values.get(&0x1C).copied().unwrap_or(0) != 0
    }
    pub fn read(&mut self, offset: u32, size: u32) -> R<u32> {
        let rel = offset - 0x800;
        if size == 4 && rel == 0x18 {
            return Ok(self.int_status);
        }
        if size == 4 && rel == 0x28 {
            return Ok(if self.link_active { 1 } else { 0 });
        }
        match self.values.get(&rel) {
            Some(v) if size == 4 && rel != 0 => Ok(*v),
            _ => bail!("Unknown MDDI host read +{rel:#x}/{size}"),
        }
    }
    pub fn write(&mut self, offset: u32, size: u32, value: u32, now: u64, dma: &mut dyn GuestMem) -> R<()> {
        let rel = offset - 0x800;
        if size != 4 || rel % 4 != 0 {
            bail!("Unknown MDDI host write +{rel:#x}/{size}");
        }
        if rel == 0 {
            if value == 0x0900 {
                self.link_active = true;
            } else if value == 0x0600 && !self.pending_reads.is_empty() {
                self.deliver_reverse_packets(dma)?;
            }
            return Ok(());
        }
        if rel == 0x18 {
            self.int_status &= !value;
            return Ok(());
        }
        if rel == 0x28 {
            bail!("Unknown MDDI host STAT write {value:#x}");
        }
        self.values.insert(rel, value);
        if rel == 0x08 && value != 0 {
            let before = self.video_packet_count;
            self.scan_forward_list(value, dma)?;
            let delay = if self.video_packet_count == before { self.short_list_delay } else { self.list_delay };
            self.int_status &= !0x8000;
            self.completion_due = Some(now + delay);
        }
        if rel == 0x20 {
            self.rev_write = Some(value);
        }
        Ok(())
    }
    fn scan_forward_list(&mut self, mut address: u32, dma: &mut dyn GuestMem) -> R<()> {
        for _ in 0..64 {
            if address == 0 {
                return Ok(());
            }
            let item = dma.read_phys(address, 0x10 + 0x0E)?;
            let header_count = u16_at(&item, 2);
            let next_ptr = u32_at(&item, 0x0A);
            if header_count >= 4 && u16_at(&item, 18) == 0x10 {
                self.video_packet_count += 1;
                let data_count = u16_at(&item, 4);
                let data_ptr = u32_at(&item, 6);
                let header = dma.read_phys(address + 16, header_count as usize)?;
                let payload = if data_count != 0 { dma.read_phys(data_ptr, data_count as usize)? } else { Vec::new() };
                if self.video_packets.len() >= 4096 {
                    self.video_packets.drain(..2048);
                }
                self.video_packets.push(VideoPacket { descriptor: address, header, data_ptr, payload });
            }
            if header_count >= 0x0E {
                let ptype = u16_at(&item, 0x12);
                let client = u16_at(&item, 0x14);
                let rw = u16_at(&item, 0x16);
                let reg = u32_at(&item, 0x18);
                if ptype == 0x92 && rw & 0x8000 != 0 {
                    if rw & 0x3FFF != 1 {
                        bail!("MDDI register read of {} words not modeled", rw & 0x3FFF);
                    }
                    self.pending_reads.push((client, reg));
                } else if ptype == 0x92 {
                    // Client write capture (Python keeps the first 128); the payload read is a DMA
                    // access that can fail like the Python one.
                    let data_count = u16_at(&item, 4);
                    let data_ptr = u32_at(&item, 6);
                    if data_count != 0 {
                        dma.read_phys(data_ptr, data_count as usize)?;
                    }
                }
            }
            address = next_ptr;
        }
        bail!("MDDI forward list longer than 64 items")
    }
    fn deliver_reverse_packets(&mut self, dma: &mut dyn GuestMem) -> R<()> {
        let base = self.values.get(&0x20).copied();
        let size = self.values.get(&0x24).copied().unwrap_or(0);
        let (base, mut rev) = match (base, self.rev_write) {
            (Some(b), Some(r)) if size != 0 => (b, r),
            _ => bail!("MDDI reverse encapsulation without REV_PTR/REV_SIZE"),
        };
        let mut count = 0;
        for (client, reg) in std::mem::take(&mut self.pending_reads) {
            let value = match self.client_registers.get(&reg) {
                Some(v) => *v,
                None => bail!("Unknown MDDI client register {reg:#x}"),
            };
            let mut packet = Vec::with_capacity(20);
            packet.extend_from_slice(&0x12u16.to_le_bytes());
            packet.extend_from_slice(&0x92u16.to_le_bytes());
            packet.extend_from_slice(&(client as u16).to_le_bytes());
            packet.extend_from_slice(&0xC001u16.to_le_bytes());
            packet.extend_from_slice(&reg.to_le_bytes());
            packet.extend_from_slice(&0u16.to_le_bytes());
            packet.extend_from_slice(&value.to_le_bytes());
            packet.extend_from_slice(&0u16.to_le_bytes());
            for byte in packet {
                dma.write_phys(rev, &[byte])?;
                rev += 1;
                if rev >= base + size {
                    rev = base;
                }
            }
            count += 1;
        }
        self.rev_write = Some(rev);
        self.values.insert(0x44, count);
        self.int_status |= 0x0004;
        Ok(())
    }
}

crate::snap_struct!(Mdp { bytes, debug_bus, status, irq_pending, irqs, scripts });
crate::snap_struct!(VideoPacket { descriptor, header, data_ptr, payload });
crate::snap_struct!(Mddi { values, client_registers, pending_reads, rev_write, int_status, link_active, video_packet_count,
                           video_packets, irqs, list_delay, short_list_delay, completion_due });
