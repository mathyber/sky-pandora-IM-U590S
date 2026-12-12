//! Sparse, explicitly reconstructed NAND (emulator/nand.py) and the PDL section directory
//! (emulator/bootstrap.py section_directory).
use crate::firmware::Firmware;
use crate::uc::{self, Engine};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const BLOCKS: u32 = 4096;
pub const PAGES_PER_BLOCK: u32 = 64;
pub const PAGE_SIZE: usize = 2048;
pub const OOB_SIZE: usize = 64;

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[derive(Clone, Debug)]
pub struct Section {
    pub offset: usize,
    pub size: usize,
    pub flash_address: u32,
}

/// Observed PDL v1 trailer: 16-byte header, 96-byte records, 16-byte footer.
pub fn section_directory(data: &[u8]) -> Result<BTreeMap<String, Section>, String> {
    if data.len() < 32 {
        return Err("Short PDL trailer".into());
    }
    let start = u32_at(data, data.len() - 4) as usize;
    let header: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    if start > data.len() - 32 || data[start..start + 16] != header {
        return Err("Invalid PDL directory header".into());
    }
    if data[data.len() - 16..data.len() - 4].iter().any(|b| *b != 0) || (data.len() - start - 32) % 96 != 0 {
        return Err("Invalid PDL directory size/footer".into());
    }
    let mut sections = BTreeMap::new();
    let mut offset = start + 16;
    while offset < data.len() - 16 {
        let field = |i: usize| u32_at(data, offset + 4 * i);
        let raw_name = &data[offset + 48..offset + 68];
        let name = String::from_utf8_lossy(raw_name.split(|b| *b == 0).next().unwrap()).to_string();
        let (source, size) = (field(2) as usize, field(4) as usize);
        if name.is_empty() || sections.contains_key(&name) || source + size > start {
            return Err("Invalid PDL section range/name".into());
        }
        sections.insert(name, Section { offset: source, size, flash_address: field(3) });
        offset += 96;
    }
    Ok(sections)
}

pub struct SparseNand {
    pages: HashMap<u32, Vec<u8>>,
    regions: Vec<(usize, Vec<u8>)>,
    erased_blocks: HashSet<u32>,
    pub partitions: Vec<Partition>,
}

#[derive(Clone, Debug)]
pub struct Partition {
    pub name: String,
    pub start_block: u32,
    pub length_blocks: u32,
}

impl SparseNand {
    pub fn read_page(&self, page: u32) -> Result<std::borrow::Cow<'_, [u8]>, String> {
        if page >= BLOCKS * PAGES_PER_BLOCK {
            return Err("NAND page outside device".into());
        }
        if let Some(p) = self.pages.get(&page) {
            return Ok(std::borrow::Cow::Borrowed(p));
        }
        if !self.erased_blocks.contains(&(page / PAGES_PER_BLOCK)) {
            let address = page as usize * PAGE_SIZE;
            for (start, data) in &self.regions {
                if *start <= address && address < start + data.len() {
                    let o = address - start;
                    let mut out = data[o..o + PAGE_SIZE].to_vec();
                    out.resize(PAGE_SIZE + OOB_SIZE, 0xFF);
                    return Ok(std::borrow::Cow::Owned(out));
                }
            }
        }
        Ok(std::borrow::Cow::Owned(vec![0xFF; PAGE_SIZE + OOB_SIZE]))
    }
    pub fn read_sector(&self, page: u32, sector: u32) -> Result<Vec<u8>, String> {
        if sector >= 4 {
            return Err("NAND sector outside page".into());
        }
        let data = self.read_page(page)?;
        let s = sector as usize;
        let mut out = data[s * 512..(s + 1) * 512].to_vec();
        out.extend_from_slice(&data[2048 + s * 16..2048 + (s + 1) * 16]);
        Ok(out)
    }
    pub fn read_oob_word(&self, page: u32, column: u32) -> Result<u32, String> {
        if column >= 32 {
            return Err("NAND spare word outside page".into());
        }
        let data = self.read_page(page)?;
        let c = column as usize;
        Ok(u16::from_le_bytes([data[2048 + c * 2], data[2049 + c * 2]]) as u32)
    }
    pub fn erase_block(&mut self, block: u32) -> Result<(), String> {
        if block >= BLOCKS {
            return Err("NAND block outside device".into());
        }
        for page in block * PAGES_PER_BLOCK..(block + 1) * PAGES_PER_BLOCK {
            self.pages.remove(&page);
        }
        self.erased_blocks.insert(block);
        Ok(())
    }
    pub fn program_sector(&mut self, page: u32, sector: u32, data: &[u8]) -> Result<(), String> {
        if sector >= 4 || data.len() != 528 {
            return Err("NAND programming requires one 512+16-byte sector".into());
        }
        let mut current = self.read_page(page)?.into_owned();
        let s = sector as usize;
        for (i, v) in data[..512].iter().enumerate() {
            current[s * 512 + i] &= v; // NAND programming can only clear bits.
        }
        for (i, v) in data[512..].iter().enumerate() {
            current[2048 + s * 16 + i] &= v;
        }
        self.pages.insert(page, current);
        Ok(())
    }
}

/// crc_32_calc 0x212014: MSB first, poly 04C11DB7, no initial/final XOR.
fn crc32_mibib(data: &[u8], seed: u32) -> u32 {
    let mut crc = seed;
    for b in data {
        crc ^= (*b as u32) << 24;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x8000_0000 != 0 { 0x04C1_1DB7 } else { 0 };
        }
    }
    crc
}

/// Execute this exact firmware's unmodified user->system table converter (nand.py).
fn convert_pdl_partition_table(fw: &Firmware) -> Result<(Vec<u8>, Vec<u8>), String> {
    let user = fw.data[0x144..0x144 + 0x1D0].to_vec();
    if (u32_at(&user, 0), u32_at(&user, 4), u32_at(&user, 8), u32_at(&user, 12)) != (0xAA7D_1B9A, 0x1F7D_48BC, 3, 13) {
        return Err("Unexpected PDL user partition table".into());
    }
    let e = Engine::new_arm926().map_err(|x| x.to_string())?;
    let ranges: [(u32, u32); 4] = [(0x21_0000, 0x2_0000), (0x252_C000, 0x3000), (0xF8_0000, 0x1000), (0x2B2_D000, 0x1000)];
    for (base, size) in ranges.iter().chain([(0x7000_0000u32, 0x2_0000u32)].iter()) {
        e.mem_map(*base as u64, *size as usize).map_err(|x| x.to_string())?;
    }
    for s in &fw.segments {
        for (base, size) in ranges {
            let lo = s.virtual_address.max(base);
            let hi = (s.virtual_address + s.file_size).min(base + size);
            if lo < hi {
                let o = s.offset + (lo - s.virtual_address) as usize;
                e.mem_write(lo as u64, &fw.data[o..o + (hi - lo) as usize]).map_err(|x| x.to_string())?;
            }
        }
    }
    let (device, source, output) = (0x7000_0000u32, 0x7000_1000u32, 0x7000_2000u32);
    for (i, (offset, value)) in [(0xCu32, 4096u32), (0x10, 64), (0x14, 2048), (0x1C, 1), (0x24, 0)].iter().enumerate() {
        let address = 0x7001_0000 + i as u32 * 16;
        let mut stub = Vec::new();
        for w in [0xE59F_0000u32, 0xE12F_FF1E, *value] {
            stub.extend_from_slice(&w.to_le_bytes());
        }
        e.mem_write(address as u64, &stub).map_err(|x| x.to_string())?;
        e.mem_write((device + offset) as u64, &address.to_le_bytes()).map_err(|x| x.to_string())?;
    }
    e.mem_write(source as u64, &user).map_err(|x| x.to_string())?;
    e.set_reg(uc::REG_R0, device);
    e.set_reg(uc::REG_R0 + 1, source);
    e.set_reg(uc::REG_R0 + 2, output);
    e.set_reg(uc::REG_SP, 0x7000_FFF0);
    e.set_reg(uc::REG_LR, 0x7001_1001);
    e.set_reg(uc::REG_CPSR, 0xD3);
    e.start_until(0x21_BD19, 0x7001_1000, 1_000_000).map_err(|x| x.to_string())?;
    if e.reg(uc::REG_PC) != 0x7001_1000 || e.reg(uc::REG_R0) != 1 {
        return Err("Firmware partition converter did not succeed".into());
    }
    let mut system = vec![0u8; user.len()];
    e.mem_read(output as u64, &mut system).map_err(|x| x.to_string())?;
    if (u32_at(&system, 0), u32_at(&system, 4), u32_at(&system, 8), u32_at(&system, 12)) != (0x55EE_73AA, 0xE35E_BDDB, 3, 13) {
        return Err("Unexpected converted system table".into());
    }
    Ok((user, system))
}

/// Synthetic MIBIB (reconstruct_mibib) plus the PDL sections at their NAND addresses
/// (load_pdl_payloads): nand_mibib_from_pdl + nand_pdl_payloads of the full-boot profile.
pub fn build_image(fw: &Firmware) -> Result<SparseNand, String> {
    let (user, system) = convert_pdl_partition_table(fw)?;
    let mut pages = HashMap::new();
    for (block, age) in [(0u32, 1u32), (1, 2)] {
        let mut data: Vec<Vec<u8>> = (0..11).map(|_| vec![0xFFu8; 2048]).collect();
        for (i, w) in [0xFE56_9FACu32, 0xCD7F_127A, 3, age].iter().enumerate() {
            data[0][i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        data[1][..system.len()].copy_from_slice(&system);
        data[9][..user.len()].copy_from_slice(&user);
        let mut crc = 0;
        for page in &data[..10] {
            crc = crc32_mibib(page, crc);
        }
        for (i, w) in [0x9D41_BEA1u32, 0xF1DE_D2EA, 1, crc].iter().enumerate() {
            data[10][i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        for (index, page) in data.iter().enumerate() {
            if page.iter().any(|b| *b != 0xFF) {
                let mut full = page.clone();
                full.resize(2048 + 64, 0xFF);
                pages.insert(block * 64 + index as u32, full);
            }
        }
    }
    let mut partitions = Vec::new();
    for i in 0..13 {
        let o = 16 + i * 28;
        let name = String::from_utf8_lossy(system[o..o + 16].split(|b| *b == 0).next().unwrap()).to_string();
        partitions.push(Partition { name, start_block: u32_at(&system, o + 16), length_blocks: u32_at(&system, o + 20) });
    }
    let names = [("INFO", "INFO"), ("AMSS", "AMSS"), ("RSC", "RSC"), ("DICTIONARY", "DIC"), ("SYMBOL", "SYM"),
                 ("QCSBL", "QCSBL"), ("OEMSBL", "OEMSBL1"), ("OEMEXTBL", "OEMEXT")];
    let block_size = (PAGES_PER_BLOCK as usize) * PAGE_SIZE;
    let mut regions = Vec::new();
    for (name, section) in section_directory(&fw.data)? {
        let Some((_, pname)) = names.iter().find(|(n, _)| *n == name) else { continue };
        let partition = partitions.iter().find(|p| p.name == format!("0:{pname}"))
            .ok_or_else(|| format!("partition 0:{pname} missing"))?;
        if section.flash_address as usize != partition.start_block as usize * block_size
            || section.size > partition.length_blocks as usize * block_size
        {
            return Err(format!("PDL section {name} disagrees with converted partition table"));
        }
        regions.push((section.flash_address as usize, fw.data[section.offset..section.offset + section.size].to_vec()));
    }
    regions.sort_by_key(|r| r.0);
    let mut previous_end = 0;
    for (start, data) in &regions {
        if start % PAGE_SIZE != 0 || data.len() % PAGE_SIZE != 0 || data.is_empty() || *start < previous_end {
            return Err("NAND backing regions must be page aligned, disjoint and inside device".into());
        }
        previous_end = start + data.len();
    }
    Ok(SparseNand { pages, regions, erased_blocks: HashSet::new(), partitions })
}

// The backing regions and partitions come from the firmware; written pages and erases are state.
crate::snap_struct!(SparseNand { pages, erased_blocks; skip regions, partitions });
