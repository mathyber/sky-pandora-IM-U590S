//! Invented UICC with a USIM application, spoken over T=0 (ETSI TS 102 221, TS 131 102).
//! Only used with `--uim-card` (docs/UIM_CARD_PROBE_RU.md). No real subscriber data and no
//! authentication: the card exists for the firmware's local checks; there is no network.
use std::collections::BTreeMap;

const MF: u16 = 0x3F00;
const ADF: u16 = 0x7FFF;
/// USIM AID: RID A000000087, application code 1002, the rest generic.
const USIM_AID: [u8; 16] = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0xFF, 0xFF, 0xFF, 0xFF];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Df,
    Transparent,
    /// Linear fixed with this record length.
    Linear(u8),
}

struct Node {
    parent: u16,
    fid: u16,
    kind: Kind,
    sfi: u8,
    name: &'static str,
}

/// IMSI digits to EF_IMSI (length byte, parity nibble 9 for an odd count).
fn imsi_bytes(digits: &str) -> Vec<u8> {
    let d: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    let mut out = vec![((d.len() + 2) / 2) as u8, (d[0] << 4) | 0x9];
    for pair in d[1..].chunks(2) {
        out.push(pair[0] | (pair.get(1).copied().unwrap_or(0xF) << 4));
    }
    out
}

/// BCD with swapped nibbles (EF_ICCID).
fn swapped_bcd(digits: &str) -> Vec<u8> {
    let d: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    d.chunks(2).map(|p| p[0] | (p.get(1).copied().unwrap_or(0xF) << 4)).collect()
}

fn padded(mut v: Vec<u8>, len: usize) -> Vec<u8> {
    v.resize(len, 0xFF);
    v
}

pub struct Card {
    nodes: Vec<Node>,
    /// File contents by index into `nodes` (state: UPDATE commands change them).
    pub data: BTreeMap<u32, Vec<u8>>,
    current_df: u16,
    current_ef: Option<u16>,
    /// Response waiting for GET RESPONSE.
    pending: Vec<u8>,
    /// T=0 command being received: header, then data.
    command: Vec<u8>,
}

impl Card {
    /// Research probe: change only EF_IMSI; EF_AD still declares a two-digit MNC.
    pub fn set_imsi(&mut self, digits: &str) -> Result<(), String> {
        if digits.len() != 15 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("probe IMSI must contain exactly 15 ASCII digits".into());
        }
        let i = self.index(0x6F07, Some(ADF)).unwrap() as u32;
        self.data.insert(i, imsi_bytes(digits));
        Ok(())
    }

    pub fn new() -> Self {
        let n = |parent, fid, kind, sfi, name| Node { parent, fid, kind, sfi, name };
        let nodes = vec![
            n(0, MF, Kind::Df, 0, "MF"),
            n(MF, 0x2FE2, Kind::Transparent, 0x02, "EF_ICCID"),
            n(MF, 0x2F00, Kind::Linear(32), 0x1E, "EF_DIR"),
            n(MF, 0x2F05, Kind::Transparent, 0x05, "EF_PL"),
            n(MF, ADF, Kind::Df, 0, "ADF_USIM"),
            n(ADF, 0x6F07, Kind::Transparent, 0x07, "EF_IMSI"),
            n(ADF, 0x6FAD, Kind::Transparent, 0x03, "EF_AD"),
            n(ADF, 0x6F38, Kind::Transparent, 0x04, "EF_UST"),
            n(ADF, 0x6F56, Kind::Transparent, 0x05, "EF_EST"),
            n(ADF, 0x6F05, Kind::Transparent, 0x02, "EF_LI"),
            n(ADF, 0x6F78, Kind::Transparent, 0x06, "EF_ACC"),
            n(ADF, 0x6F31, Kind::Transparent, 0x12, "EF_HPPLMN"),
            n(ADF, 0x6F7B, Kind::Transparent, 0x0D, "EF_FPLMN"),
            n(ADF, 0x6F7E, Kind::Transparent, 0x0B, "EF_LOCI"),
            n(ADF, 0x6F73, Kind::Transparent, 0x0C, "EF_PSLOCI"),
            n(ADF, 0x6F08, Kind::Transparent, 0x08, "EF_KEYS"),
            n(ADF, 0x6F09, Kind::Transparent, 0x09, "EF_KEYSPS"),
            n(ADF, 0x6F5B, Kind::Transparent, 0x0F, "EF_START_HFN"),
            n(ADF, 0x6F5C, Kind::Transparent, 0x10, "EF_THRESHOLD"),
        ];
        let mut dir = vec![0x61, 0x1A, 0x4F, 0x10];
        dir.extend_from_slice(&USIM_AID);
        dir.extend_from_slice(&[0x50, 0x04, b'U', b'S', b'I', b'M']);
        let contents: Vec<(u16, Vec<u8>)> = vec![
            (0x2FE2, swapped_bcd("89820000000000000017")),
            (0x2F00, padded(dir, 32)),
            (0x2F05, padded(b"koen".to_vec(), 8)),
            (0x6F07, imsi_bytes("450050000000001")),
            (0x6FAD, vec![0x00, 0x00, 0x00, 0x02]),
            (0x6F38, vec![0x00; 8]),
            (0x6F56, vec![0x00]),
            (0x6F05, padded(b"ko".to_vec(), 4)),
            (0x6F78, vec![0x00, 0x01]),
            (0x6F31, vec![0x01]),
            (0x6F7B, vec![0xFF; 12]),
            (0x6F7E, vec![0xFF, 0xFF, 0xFF, 0xFF, 0x54, 0xF0, 0x50, 0xFF, 0xFE, 0xFF, 0x01]),
            (0x6F73, vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x54, 0xF0, 0x50, 0xFF, 0xFE, 0xFF, 0x01]),
            (0x6F08, padded(vec![0x07], 33)),
            (0x6F09, padded(vec![0x07], 33)),
            (0x6F5B, vec![0xF0, 0x00, 0x00, 0xF0, 0x00, 0x00]),
            (0x6F5C, vec![0xFF, 0xFF, 0xFF]),
        ];
        let mut data = BTreeMap::new();
        for (fid, bytes) in contents {
            let i = nodes.iter().position(|n| n.fid == fid).unwrap();
            data.insert(i as u32, bytes);
        }
        Card { nodes, data, current_df: MF, current_ef: None, pending: Vec::new(), command: Vec::new() }
    }

    pub fn reset(&mut self) {
        self.current_df = MF;
        self.current_ef = None;
        self.pending.clear();
        self.command.clear();
    }

    fn index(&self, fid: u16, parent: Option<u16>) -> Option<usize> {
        self.nodes.iter().position(|n| n.fid == fid && parent.is_none_or(|p| n.parent == p || n.fid == MF))
    }
    fn node(&self, fid: u16) -> &Node {
        &self.nodes[self.index(fid, None).unwrap()]
    }

    /// Select by file id relative to the current DF (TS 102 221 8.4.1 search order, simplified).
    fn find_fid(&self, fid: u16) -> Option<u16> {
        if fid == MF || fid == ADF || fid == self.current_df {
            return Some(fid);
        }
        let parent = self.node(self.current_df).parent;
        [self.current_df, parent].iter().find_map(|df| self.index(fid, Some(*df)).map(|i| self.nodes[i].fid))
            .or_else(|| (fid == parent).then_some(parent))
    }

    fn fcp(&self, fid: u16) -> Vec<u8> {
        let node = self.node(fid);
        let mut body = Vec::new();
        match node.kind {
            Kind::Df => body.extend_from_slice(&[0x82, 0x02, 0x78, 0x21]),
            Kind::Transparent => body.extend_from_slice(&[0x82, 0x02, 0x41, 0x21]),
            Kind::Linear(len) => {
                let records = self.contents(fid).len() / len as usize;
                body.extend_from_slice(&[0x82, 0x05, 0x42, 0x21, 0x00, len, records as u8]);
            }
        }
        body.extend_from_slice(&[0x83, 0x02, (fid >> 8) as u8, fid as u8]);
        if fid == ADF {
            body.extend_from_slice(&[0x84, 0x10]);
            body.extend_from_slice(&USIM_AID);
        }
        if node.kind == Kind::Df {
            // Proprietary template A5 with UICC characteristics (tag 80): 0x71 = clock stop
            // allowed, supply voltage classes A, B and C. The firmware checks bit 0x40 (1.8 V)
            // or 0x20 (3 V) in this byte after SELECT MF and powers the card down without it.
            body.extend_from_slice(&[0xA5, 0x03, 0x80, 0x01, 0x71]);
        }
        body.extend_from_slice(&[0x8A, 0x01, 0x05]);
        if node.kind == Kind::Df {
            // PIN status template: PS_DO 00 (no PIN enabled), key references PIN1 01 and PIN2 81.
            body.extend_from_slice(&[0xC6, 0x09, 0x90, 0x01, 0x00, 0x83, 0x01, 0x01, 0x83, 0x01, 0x81]);
        } else {
            let size = self.contents(fid).len();
            body.extend_from_slice(&[0x8B, 0x03, 0x6F, 0x06, 0x01, 0x80, 0x02, (size >> 8) as u8, size as u8]);
            if node.sfi != 0 {
                body.extend_from_slice(&[0x88, 0x01, node.sfi << 3]);
            }
        }
        let mut out = vec![0x62, body.len() as u8];
        out.extend(body);
        out
    }

    fn contents(&self, fid: u16) -> &[u8] {
        self.index(fid, None).and_then(|i| self.data.get(&(i as u32))).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// EF for a READ/UPDATE: short file identifier when bit 8 of `p1_or_sfi` is set.
    fn target_ef(&mut self, sfi: Option<u8>) -> Option<u16> {
        if let Some(sfi) = sfi {
            let df = self.current_df;
            let fid = self.nodes.iter().find(|n| n.parent == df && n.sfi == sfi && n.kind != Kind::Df)?.fid;
            self.current_ef = Some(fid);
        }
        self.current_ef
    }

    /// Bytes from the terminal; returns bytes for the terminal and a log line per finished command.
    pub fn receive(&mut self, byte: u8, log: &mut Vec<String>) -> Vec<u8> {
        self.command.push(byte);
        if self.command.len() < 5 {
            return Vec::new();
        }
        let (cla, ins, p1, p2, p3) = (self.command[0], self.command[1], self.command[2], self.command[3], self.command[4]);
        let to_card = matches!(ins, 0xA4 | 0xD6 | 0xDC | 0x20 | 0x24 | 0x26 | 0x28 | 0x2C | 0x10 | 0xC2 | 0x14 | 0x88 | 0xE2 | 0x32 | 0xAA);
        if to_card && p3 > 0 {
            if self.command.len() == 5 {
                return vec![ins]; // procedure byte: send the data
            }
            if self.command.len() < 5 + p3 as usize {
                return Vec::new();
            }
        }
        let command = std::mem::take(&mut self.command);
        let data = &command[5..];
        let (out, sw, note) = self.execute(cla, ins, p1, p2, p3, data);
        log.push(format!("APDU {} -> {}{:02X} {:02X}{}", hex(&command), if out.is_empty() { String::new() } else { format!("[{}] ", out.len()) },
                         sw >> 8, sw & 0xFF, if note.is_empty() { String::new() } else { format!("  {note}") }));
        let mut reply = Vec::new();
        if !out.is_empty() {
            reply.push(ins);
            reply.extend(out);
        }
        reply.extend_from_slice(&[(sw >> 8) as u8, sw as u8]);
        reply
    }

    /// Data to the terminal, status word and a note for the log.
    fn execute(&mut self, cla: u8, ins: u8, p1: u8, p2: u8, p3: u8, data: &[u8]) -> (Vec<u8>, u16, String) {
        let le = if p3 == 0 { 256 } else { p3 as usize };
        // Outgoing data must match P3 exactly in T=0, otherwise 6C xx.
        let send = |bytes: Vec<u8>, note: String| -> (Vec<u8>, u16, String) {
            if bytes.len() != le {
                (Vec::new(), 0x6C00 | (bytes.len() as u16 & 0xFF), note)
            } else {
                (bytes, 0x9000, note)
            }
        };
        match (cla & 0xF0, ins) {
            (0x00, 0xA4) => {
                let target = match p1 {
                    0x00 if data.len() == 2 => self.find_fid(u16::from_be_bytes([data[0], data[1]])),
                    0x04 if data.len() >= 5 && data[..5] == USIM_AID[..5] => Some(ADF),
                    0x08 | 0x09 if data.len() % 2 == 0 => {
                        let mut df = if p1 == 0x08 { MF } else { self.current_df };
                        let mut found = Some(df);
                        for pair in data.chunks(2) {
                            let fid = u16::from_be_bytes([pair[0], pair[1]]);
                            found = self.index(fid, Some(df)).map(|i| self.nodes[i].fid).or((fid == ADF).then_some(ADF));
                            match found {
                                Some(f) if self.node(f).kind == Kind::Df => df = f,
                                Some(_) => {}
                                None => break,
                            }
                        }
                        found
                    }
                    _ => None,
                };
                let Some(fid) = target else {
                    return (Vec::new(), 0x6A82, format!("SELECT {} not found", hex(data)));
                };
                if self.node(fid).kind == Kind::Df {
                    self.current_df = fid;
                    self.current_ef = None;
                } else {
                    self.current_df = self.node(fid).parent;
                    self.current_ef = Some(fid);
                }
                let name = self.node(fid).name;
                if p2 & 0x0C == 0x0C {
                    return (Vec::new(), 0x9000, format!("SELECT {name}"));
                }
                self.pending = self.fcp(fid);
                (Vec::new(), 0x6100 | self.pending.len() as u16, format!("SELECT {name}"))
            }
            (0x00, 0xC0) => {
                if self.pending.is_empty() {
                    return (Vec::new(), 0x6F00, "GET RESPONSE without data".into());
                }
                let r = std::mem::take(&mut self.pending);
                if r.len() != le {
                    let n = r.len();
                    self.pending = r;
                    return (Vec::new(), 0x6C00 | n as u16, String::new());
                }
                (r, 0x9000, String::new())
            }
            (0x00, 0xB0) => {
                let sfi = (p1 & 0x80 != 0).then_some(p1 & 0x1F);
                let offset = if sfi.is_some() { p2 as usize } else { ((p1 as usize) << 8) | p2 as usize };
                let Some(fid) = self.target_ef(sfi) else {
                    return (Vec::new(), if sfi.is_some() { 0x6A82 } else { 0x6986 }, format!("READ BINARY sfi {sfi:?}: no EF"));
                };
                let name = self.node(fid).name;
                let body = self.contents(fid);
                if offset > body.len() {
                    return (Vec::new(), 0x6B00, format!("READ BINARY {name} offset {offset}"));
                }
                let end = (offset + le).min(body.len());
                send(body[offset..end].to_vec(), format!("READ BINARY {name}"))
            }
            (0x00, 0xB2) => {
                let sfi = (p2 >> 3 != 0).then_some(p2 >> 3);
                let Some(fid) = self.target_ef(sfi) else {
                    return (Vec::new(), 0x6A82, format!("READ RECORD sfi {sfi:?}: no EF"));
                };
                let node = self.node(fid);
                let (name, Kind::Linear(len)) = (node.name, node.kind) else {
                    return (Vec::new(), 0x6981, "READ RECORD on a transparent EF".into());
                };
                let body = self.contents(fid);
                let at = (p1 as usize).wrapping_sub(1) * len as usize;
                if p2 & 7 != 4 || p1 == 0 || at + len as usize > body.len() {
                    return (Vec::new(), 0x6A83, format!("READ RECORD {name} {p1} mode {}", p2 & 7));
                }
                send(body[at..at + len as usize].to_vec(), format!("READ RECORD {name} {p1}"))
            }
            (0x80, 0xF2) => {
                if p2 == 0x0C {
                    return (Vec::new(), 0x9000, "STATUS".into());
                }
                send(self.fcp(self.current_df), "STATUS".into())
            }
            (0x00, 0x20) => (Vec::new(), 0x9000, format!("VERIFY key {p2:#04x} (PIN disabled)")),
            // UNBLOCK PIN without data asks for the PUK retry counter: 63 CA = 10 tries left.
            (0x00, 0x2C) if data.is_empty() => (Vec::new(), 0x63CA, format!("UNBLOCK PIN key {p2:#04x} status (10 tries)")),
            (0x00, 0xD6) | (0x00, 0xDC) => {
                let name = self.current_ef.map(|f| self.node(f).name).unwrap_or("?");
                // Accepted and kept only for transparent files at offset 0..len.
                if ins == 0xD6 {
                    if let Some(fid) = self.current_ef {
                        let i = self.index(fid, None).unwrap() as u32;
                        let offset = ((p1 as usize) << 8) | p2 as usize;
                        if let Some(body) = self.data.get_mut(&i) {
                            if offset + data.len() <= body.len() {
                                body[offset..offset + data.len()].copy_from_slice(data);
                            }
                        }
                    }
                }
                (Vec::new(), 0x9000, format!("UPDATE {name}"))
            }
            (0x80, 0x10) => (Vec::new(), 0x9000, "TERMINAL PROFILE".into()),
            _ => (Vec::new(), 0x6D00, format!("unsupported CLA {cla:02X} INS {ins:02X}")),
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

crate::snap_struct!(Card { data, current_df, current_ef, pending, command; skip nodes });

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_imsi_changes_only_the_requested_file() {
        let mut card = Card::new();
        let before = card.data.clone();
        card.set_imsi("250010000000001").unwrap();
        assert_eq!(card.contents(0x6F07), &[8, 0x29, 0x05, 0x10, 0, 0, 0, 0, 0x10]);
        let changed: Vec<_> = card.data.iter().filter(|(k, v)| before.get(k) != Some(v)).collect();
        assert_eq!(changed.len(), 1);
    }

    #[test]
    fn invalid_imsi_does_not_change_card() {
        let mut card = Card::new();
        let before = card.data.clone();
        for value in ["", "25001", "25001000000000x", "2500100000000001"] {
            assert!(card.set_imsi(value).is_err());
            assert_eq!(card.data, before);
        }
    }
}
