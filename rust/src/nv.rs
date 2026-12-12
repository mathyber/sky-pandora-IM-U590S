//! NV items from a real-phone dump at nvio_read_item (emulator/nv_override.py).
//! The dump file holds device data: it is read at run time and never stored in the repository.
use crate::uc::{self, Engine};
use std::collections::{BTreeMap, HashSet};

pub const READ_ITEM: u32 = 0x0059_3DA4;
pub const WRITE_ITEM: u32 = 0x0059_4388;
pub const ITEM_TABLE: u32 = 0x0168_07A4;
const ITEM_LIMIT: u32 = 0x1ABA;
const DONE: u32 = 0;
const NOT_ACTIVE: u32 = 5;

pub struct NvOverride {
    items: BTreeMap<u32, Vec<u8>>,
    not_active: HashSet<u32>,
    written: HashSet<u32>,
    pub served: u64,
    pub writes: u64,
}

/// Minimal JSON reader for the dump: objects, arrays and strings (other values are skipped).
enum Json {
    Obj(Vec<(String, Json)>),
    Arr(Vec<Json>),
    Str(String),
    Other,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}
impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    if self.s.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return Ok(Json::Obj(out));
                    }
                    let Json::Str(k) = self.value()? else { return Err("JSON key".into()) };
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err("JSON ':'".into());
                    }
                    self.i += 1;
                    out.push((k, self.value()?));
                    self.ws();
                    if self.s.get(self.i) == Some(&b',') {
                        self.i += 1;
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    if self.s.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return Ok(Json::Arr(out));
                    }
                    out.push(self.value()?);
                    self.ws();
                    if self.s.get(self.i) == Some(&b',') {
                        self.i += 1;
                    }
                }
            }
            Some(b'"') => {
                self.i += 1;
                let mut out = String::new();
                while let Some(&c) = self.s.get(self.i) {
                    self.i += 1;
                    match c {
                        b'"' => return Ok(Json::Str(out)),
                        b'\\' => {
                            let e = *self.s.get(self.i).ok_or("JSON escape")?;
                            self.i += 1;
                            if e == b'u' {
                                self.i += 4;
                                out.push('?');
                            } else {
                                out.push(e as char);
                            }
                        }
                        _ => out.push(c as char),
                    }
                }
                Err("JSON string".into())
            }
            Some(_) => {
                while self.i < self.s.len() && !b",}]".contains(&self.s[self.i]) {
                    self.i += 1;
                }
                Ok(Json::Other)
            }
            None => Err("JSON end".into()),
        }
    }
}

fn hex_u32(s: &str) -> Result<u32, String> {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| format!("{s}: {e}"))
}
fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

impl NvOverride {
    pub fn load(path: &std::path::Path) -> Result<NvOverride, String> {
        let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let Json::Obj(top) = (Parser { s: &text, i: 0 }).value()? else { return Err("NV dump is not an object".into()) };
        let mut nv = NvOverride { items: BTreeMap::new(), not_active: HashSet::new(), written: HashSet::new(), served: 0, writes: 0 };
        for (key, value) in top {
            match (key.as_str(), value) {
                ("items", Json::Obj(items)) => {
                    for (k, v) in items {
                        let Json::Str(v) = v else { return Err("NV item value".into()) };
                        let data = hex_bytes(&v)?;
                        if data.len() != 128 {
                            return Err("NV dump item is not 128 bytes".into());
                        }
                        nv.items.insert(hex_u32(&k)?, data);
                    }
                }
                ("not_active", Json::Arr(list)) => {
                    for v in list {
                        let Json::Str(v) = v else { return Err("NV not_active entry".into()) };
                        nv.not_active.insert(hex_u32(&v)?);
                    }
                }
                _ => {}
            }
        }
        Ok(nv)
    }

    fn answer(&mut self, item: u32, index: u32, size: u32, indexed: bool) -> Option<(u32, Vec<u8>)> {
        if self.written.contains(&item) || index != 0 {
            return None;
        }
        if self.not_active.contains(&item) {
            self.served += 1;
            return Some((NOT_ACTIVE, Vec::new()));
        }
        let data = self.items.get(&item)?;
        let value = if indexed { &data[1..] } else { &data[..] };
        if indexed && data[0] != 0 || size as usize > value.len() {
            return None;
        }
        self.served += 1;
        Some((DONE, value[..size as usize].to_vec()))
    }

    /// True when execution was redirected (PC written, no emu_stop: Unicorn restarts at the new PC).
    pub fn service(&mut self, e: &Engine, address: u32) -> bool {
        if address == WRITE_ITEM {
            self.writes += 1;
            self.written.insert(e.reg(uc::REG_R0) & 0xFFFF);
            return false;
        }
        if address != READ_ITEM {
            return false;
        }
        let item = e.reg(uc::REG_R0) & 0xFFFF;
        if item >= ITEM_LIMIT {
            return false;
        }
        let index = e.reg(uc::REG_R0 + 1) & 0xFF;
        let data = e.reg(uc::REG_R0 + 2);
        let size = e.reg(uc::REG_R0 + 3);
        let mut count = [0u8; 2];
        if e.mem_read((ITEM_TABLE + 8 * item + 4) as u64, &mut count).is_err() {
            return false;
        }
        let Some((status, value)) = self.answer(item, index, size, u16::from_le_bytes(count) != 0) else { return false };
        if !value.is_empty() {
            let _ = e.mem_write(data as u64, &value);
        }
        e.set_reg(uc::REG_R0, status);
        e.set_reg(uc::REG_PC, e.reg(uc::REG_LR));
        true
    }
}

crate::snap_struct!(NvOverride { items, not_active, written, served, writes });
