//! Validated ELF32 ARM view inside a PDL (port of emulator/firmware.py).

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct Segment {
    pub offset: usize,
    pub virtual_address: u32,
    pub physical: u32,
    pub file_size: u32,
    pub memory_size: u32,
    pub flags: u32,
}

pub struct Firmware {
    pub path: PathBuf,
    pub base: usize,
    pub data: Vec<u8>,
    pub entry_virtual: u32,
    pub entry_physical: u32,
    pub segments: Vec<Segment>,
}

fn u16_at(d: &[u8], o: usize) -> u16 { u16::from_le_bytes([d[o], d[o + 1]]) }
fn u32_at(d: &[u8], o: usize) -> u32 { u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) }

impl Firmware {
    pub fn load(path: &Path) -> Result<Firmware, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !data.starts_with(b"$PDL_PHONE_INFO_MAGIC$") {
            return Err("Not an expected PDL container".into());
        }
        let base = data.windows(4).position(|w| w == b"\x7fELF").ok_or("No ELF found")?;
        let ident = &data[base..base + 16];
        if &ident[4..7] != b"\x01\x01\x01" || u16_at(&data, base + 16) != 2
            || u16_at(&data, base + 18) != 40 || u32_at(&data, base + 20) != 1 {
            return Err("Expected executable little-endian ELF32 ARM".into());
        }
        let entry_virtual = u32_at(&data, base + 24);
        let phoff = u32_at(&data, base + 28) as usize;
        let phentsize = u16_at(&data, base + 42) as usize;
        let phnum = u16_at(&data, base + 44) as usize;
        if phentsize != 32 || phnum == 0 {
            return Err("Unexpected program header layout".into());
        }
        let mut segments = Vec::new();
        for i in 0..phnum {
            let h = base + phoff + i * phentsize;
            let w: Vec<u32> = (0..8).map(|k| u32_at(&data, h + 4 * k)).collect();
            if w[0] != 1 {
                continue;
            }
            let (off, va, pa, fs, ms, flags) = (w[1], w[2], w[3], w[4], w[5], w[6]);
            if fs > ms || base + off as usize + fs as usize > data.len() {
                return Err(format!("Invalid ELF segment {i}"));
            }
            if pa as u64 + ms as u64 > 1 << 32 || va as u64 + ms as u64 > 1 << 32 {
                return Err("Segment exceeds ARM32 address space".into());
            }
            segments.push(Segment { offset: base + off as usize, virtual_address: va, physical: pa,
                                    file_size: fs, memory_size: ms, flags });
        }
        let entries: Vec<&Segment> = segments.iter()
            .filter(|s| s.virtual_address <= entry_virtual && (entry_virtual as u64) < s.virtual_address as u64 + s.file_size as u64)
            .collect();
        if entries.len() != 1 {
            return Err("Ambiguous or missing entry segment".into());
        }
        let entry_physical = entries[0].physical + entry_virtual - entries[0].virtual_address;
        Ok(Firmware { path: path.to_path_buf(), base, data, entry_virtual, entry_physical, segments })
    }

    pub fn payload(&self, s: &Segment) -> &[u8] {
        &self.data[s.offset..s.offset + s.file_size as usize]
    }

    /// `n` bytes of the image at a virtual address, when one segment holds all of them.
    pub fn bytes_at(&self, address: u32, n: usize) -> Option<&[u8]> {
        self.segments.iter().find_map(|s| {
            let start = address.checked_sub(s.virtual_address)? as usize;
            (start + n <= s.file_size as usize).then(|| &self.payload(s)[start..start + n])
        })
    }

    /// FNV-1a style over the whole file in 8-byte words: any change gives another tag
    /// (snapshots, reference check).
    pub fn tag(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325 ^ self.data.len() as u64;
        let words = self.data.chunks_exact(8);
        let tail = words.remainder();
        for w in words {
            h = (h ^ u64::from_le_bytes(w.try_into().unwrap())).wrapping_mul(0x100000001b3);
        }
        for b in tail {
            h = (h ^ *b as u64).wrapping_mul(0x100000001b3);
        }
        h
    }

    /// The S0189128 PDL under sky-pandora-sources (same search as the Python tools).
    pub fn find_default(root: &Path) -> Option<PathBuf> {
        fn walk(dir: &Path, out: &mut Option<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else { return };
            for e in entries.flatten() {
                let p = e.path();
                if out.is_some() { return; }
                if p.is_dir() { walk(&p, out); }
                else if p.file_name().map(|n| n == "IM-U590S_S0189128.pdl").unwrap_or(false) { *out = Some(p); }
            }
        }
        let mut found = None;
        walk(root, &mut found);
        found
    }
}
