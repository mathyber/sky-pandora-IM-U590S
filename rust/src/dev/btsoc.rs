//! Invented Bluetooth controller behind UART1DM (docs/BLUETOOTH_RU.md). Option `--bluetooth`.
//! Transport: HCI UART (H4): 0x01 command, 0x02 ACL data, 0x04 event. The real phone has a
//! Qualcomm BTS402x SoC; vendor-specific commands are answered only where documented here.
//! Every packet both ways goes to the log.

pub struct BtSoc {
    /// Bytes from the host not yet forming a whole packet.
    pending: Vec<u8>,
    /// Bytes for the host (events), waiting for the UART receiver.
    pub out: Vec<u8>,
    pub log: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ")
}

impl BtSoc {
    pub fn new() -> Self {
        BtSoc { pending: Vec::new(), out: Vec::new(), log: Vec::new() }
    }
    fn note(&mut self, text: String) {
        if std::env::var_os("SKYEMU_BT_TRACE").is_some() {
            eprintln!("bt: {text}");
        }
        self.log.push(text);
    }
    /// TX line held low (UART break) or released.
    pub fn line_break(&mut self, on: bool) {
        self.note(if on { "UART break start".into() } else { "UART break stop".into() });
    }
    /// Bytes the host transmitted.
    pub fn receive(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        loop {
            let Some(&kind) = self.pending.first() else { return };
            let need = match kind {
                0x01 if self.pending.len() >= 4 => 4 + self.pending[3] as usize,
                0x02 if self.pending.len() >= 5 => 5 + u16::from_le_bytes([self.pending[3], self.pending[4]]) as usize,
                0x01 | 0x02 => return,
                _ => {
                    let junk = std::mem::take(&mut self.pending);
                    self.note(format!("host bytes outside H4 framing: {}", hex(&junk)));
                    return;
                }
            };
            if self.pending.len() < need {
                return;
            }
            let packet: Vec<u8> = self.pending.drain(..need).collect();
            self.packet(&packet);
        }
    }
    fn packet(&mut self, p: &[u8]) {
        if p[0] != 0x01 {
            self.note(format!("ACL {}", hex(p)));
            return;
        }
        let opcode = u16::from_le_bytes([p[1], p[2]]);
        let (ogf, ocf) = (opcode >> 10, opcode & 0x3FF);
        self.note(format!("command OGF {ogf:#04x} OCF {ocf:#05x}: {}", hex(&p[4..])));
    }
}

crate::snap_struct!(BtSoc { pending, out, log });
