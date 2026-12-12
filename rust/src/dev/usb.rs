//! USB startup models (devices.py USBStartupControl, USBSecondaryCommand, usb_phy.py) with the
//! verified-site guards of run.py attach_device. ui-fastpath option values are built in.
use super::{Map, R};
use crate::bail;

const HAL_READ32: u32 = 0x01B0_86D6;
const HAL_WRITE32: u32 = 0x01B0_870C;
const RMW_READ_PCS: [u32; 3] = [0x01B0_873A, 0x01B0_8760, 0x01B0_8788];

#[derive(Default)]
struct UsbMode {
    word: Option<u32>,
}
impl UsbMode {
    fn read(&self) -> R<u32> {
        match self.word {
            Some(w) => Ok(w),
            None => bail!("USBMODE read before any guest write; reset value unknown"),
        }
    }
    fn write(&mut self, value: u32) -> R<()> {
        if value & !0x3F != 0 || value & 3 == 1 {
            bail!("Unsupported USBMODE write {value:#x}");
        }
        self.word = Some(value);
        Ok(())
    }
}

pub struct UsbStartup {
    phy_a68_word: u32,
    otg_inputs: u32,
    otg_controls: u32,
    otg_status: u32,
    otg_enable: u32,
    mode: UsbMode,
    interrupt_mask: Option<u32>,
    ahb_words: Map,
    portsc_control_word: Option<u32>,
    function_control: u32,
    interface_control: u32,
    phy_registers: Map,
    viewport_word: Option<u32>,
    reset_requested: bool,
    reset_busy_reads_left: u32,
    command_vendor_bits: u32,
}

impl UsbStartup {
    pub const BASE: u32 = 0x8000_2000;
    pub fn new() -> Self {
        let otgsc = 0x1120u32;
        UsbStartup {
            phy_a68_word: 0,
            otg_inputs: otgsc & 0x7F00,
            otg_controls: otgsc & 0xFF,
            otg_status: otgsc & 0x7F_0000,
            otg_enable: otgsc & 0x7F00_0000,
            mode: UsbMode::default(),
            interrupt_mask: None,
            ahb_words: [(0x90, 0), (0x98, 0), (0x9C, 0)].into_iter().collect(),
            portsc_control_word: None,
            function_control: 0x41,
            interface_control: 0,
            phy_registers: [(0x15, 0), (0x31, 0), (0x14, 0), (0x30, 0)].into_iter().collect(),
            viewport_word: None,
            reset_requested: false,
            reset_busy_reads_left: 0,
            command_vendor_bits: 0,
        }
    }
    fn otg_word(&self) -> u32 {
        self.otg_inputs | self.otg_controls | self.otg_status | self.otg_enable
    }
    fn ahb_field(off: u32) -> u32 {
        match off {
            0x90 => 0x7,
            0x98 => 0xF,
            _ => 0x20,
        }
    }
    /// run.py attach_device: USB reads outside the verified register/site pairs stop the run.
    pub fn read_allowed(&self, off: u32, pc: u32) -> bool {
        pc == HAL_READ32 && [0x170, 0x1A4, 0x1A8, 0x148, 0x104, 0x00C, 0x184, 0x140].contains(&off)
            || self.ahb_words.contains_key(&off) && RMW_READ_PCS.contains(&pc)
            || off == 0x184 && pc == 0x01B0_873A
            || off == 0x140 && pc == 0x01B0_873A
            || pc == 0x01B0_871E && [0x140, 0x1A4, 0x184].contains(&off)
            || pc == 0x01B0_86B6 && off == 0x100
            || pc == 0x01B0_86C6 && off == 0x102
    }
    pub fn write_allowed(&self, off: u32, pc: u32) -> bool {
        pc == HAL_WRITE32
            || self.ahb_words.contains_key(&off) && [0x01B0_873E, 0x01B0_8764, 0x01B0_878E].contains(&pc)
            || off == 0x184 && pc == 0x01B0_873E
            || off == 0x140 && pc == 0x01B0_873E
    }
    pub fn read_phy_control(&mut self, off: u32, size: u32, pc: u32) -> R<u32> {
        if (off, size, pc) != (0xA68, 4, 0x0183_071E) {
            bail!("Unknown USB PHY control read {off:#x}/{size} at {pc:#x}");
        }
        Ok(self.phy_a68_word)
    }
    pub fn write_phy_control(&mut self, off: u32, size: u32, value: u32, pc: u32) -> R<()> {
        if (off, size, pc) != (0xA68, 4, 0x0183_0724) || value > 0x1F {
            bail!("Unknown USB PHY control write {off:#x}/{size}={value:#x} at {pc:#x}");
        }
        self.phy_a68_word = value;
        Ok(())
    }
    /// PORTSC via the masked HAL reader (pc 0x01B0871E, mask in r2).
    pub fn read_portsc_masked(&mut self, mask: u32) -> R<u32> {
        match self.portsc_control_word {
            Some(w) if mask != 0 => Ok(w),
            _ => bail!("PORTSC masked read {mask:#x} outside written control fields"),
        }
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32) -> R<()> {
        if size == 4 {
            if let Some(old) = self.ahb_words.get(&off).copied() {
                if (value ^ old) & !Self::ahb_field(off) != 0 {
                    bail!("USB AHB word {off:#x} write {value:#x} changes bits outside known fields");
                }
                self.ahb_words.insert(off, value);
                return Ok(());
            }
        }
        if (off, size) == (0x148, 4) {
            if value > 0x1FF {
                bail!("Unsupported USBINTR enable mask {value:#x}");
            }
            self.interrupt_mask = Some(value);
        } else if (off, size) == (0x1A4, 4) {
            if value & !0x7F7F_7FFF != 0 {
                bail!("Unsupported USB OTGSC write {value:#x}");
            }
            self.otg_controls = value & 0xFF;
            self.otg_enable = value & 0x7F00_0000;
            self.otg_status &= !(value & 0x7F_0000);
        } else if (off, size) == (0x1A8, 4) {
            self.mode.write(value)?;
        } else if (off, size, value) == (0x140, 4, 2) {
            if self.reset_busy_reads_left != 0 {
                bail!("USB reset requested again while reset is pending");
            }
            self.interrupt_mask = None;
            self.reset_requested = true;
            self.reset_busy_reads_left = 1;
            self.command_vendor_bits = 0;
        } else if (off, size) == (0x140, 4) && self.reset_requested && self.reset_busy_reads_left == 0
            && value & !0x6000_0000 == 0 && value & self.command_vendor_bits == self.command_vendor_bits
        {
            self.command_vendor_bits = value;
        } else if off == 0x170 && size == 4 {
            let address = (value >> 16) & 0xFF;
            let response;
            if value & 0xFF00_FFFF == 0x4000_0000 {
                let data = match address {
                    4..=6 => self.function_control,
                    7..=9 => self.interface_control,
                    _ => match self.phy_registers.get(&address) {
                        Some(d) => *d,
                        None => bail!("Unknown USB PHY register {address:#x}"),
                    },
                };
                response = (value & !0x4000_0000) | (data << 8);
            } else if value & 0xFF00_FF00 == 0x6000_0000 {
                let data = value & 0xFF;
                match address {
                    4..=6 => {
                        if data > 0x7F {
                            bail!("Unknown ULPI Function Control write {address:#x}={data:#x}");
                        }
                        let before = self.function_control;
                        let after = match address {
                            4 => data,
                            5 => before | data,
                            _ => before & !data,
                        };
                        if after & 0x20 != 0 {
                            bail!("ULPI PHY RESET effects are not modeled");
                        }
                        self.function_control = after;
                    }
                    7..=9 => {
                        let before = self.interface_control;
                        self.interface_control = match address {
                            7 => data,
                            8 => before | data,
                            _ => before & !data,
                        };
                    }
                    0x30..=0x3F if self.phy_registers.contains_key(&address) => {
                        self.phy_registers.insert(address, data);
                    }
                    _ => bail!("Unknown USB PHY write {address:#x}={data:#x}"),
                }
                response = value & !0x4000_0000;
            } else {
                bail!("Unsupported USB PHY command {value:#x}; only port-0 byte commands modeled");
            }
            self.viewport_word = Some(response);
        } else if (off, size) == (0x184, 4) && self.portsc_control_word.map_or(false, |w| value == w | (1 << 23)) {
            *self.portsc_control_word.as_mut().unwrap() |= 1 << 23;
        } else if (off, size, value) == (0x184, 4, 0x8000_0000) {
            self.portsc_control_word = Some(value & 0xC180_0000);
        } else {
            bail!("Unknown USB startup write {off:#x}/{size}={value:#x}");
        }
        Ok(())
    }
    pub fn read(&mut self, off: u32, size: u32) -> R<u32> {
        if size == 4 {
            if let Some(v) = self.ahb_words.get(&off) {
                return Ok(*v);
            }
        }
        match (off, size) {
            (0x184, 4) => match self.portsc_control_word {
                Some(w) => Ok(w),
                None => bail!("PORTSC full read before control fields were written"),
            },
            (0x00C, 4) => Ok(0x21),
            (0x104, 4) => Ok(0x0001_0011),
            (0x102, 2) => Ok(0x0100),
            (0x100, 1) => Ok(0x40),
            (0x148, 4) => match self.interrupt_mask {
                Some(w) => Ok(w),
                None => bail!("USBINTR read before guest write; reset value unknown"),
            },
            (0x1A4, 4) => Ok(self.otg_word()),
            (0x1A8, 4) => self.mode.read(),
            (0x140, 4) if self.reset_requested => {
                if self.reset_busy_reads_left != 0 {
                    self.reset_busy_reads_left -= 1;
                    return Ok(2);
                }
                Ok(self.command_vendor_bits)
            }
            (0x170, 4) if self.viewport_word.is_some() => Ok(self.viewport_word.unwrap()),
            _ => bail!("Unknown USB startup read {off:#x}/{size}"),
        }
    }
}

pub struct UsbSecondary {
    word: u32,
    portsc_controls: Option<u32>,
    mode: UsbMode,
    host_registers: Map,
    reset_busy_reads_left: u32,
}
const PORTSC_WRITABLE: u32 = 0xC1F0_D000;
const PORTSC_W1C: u32 = 0x2A;

impl UsbSecondary {
    pub const BASE: u32 = 0x8000_3000;
    pub fn new() -> Self {
        UsbSecondary { word: 0, portsc_controls: None, mode: UsbMode::default(), host_registers: Map::new(), reset_busy_reads_left: 0 }
    }
    pub fn read(&mut self, off: u32, size: u32, pc: u32) -> R<u32> {
        match (off, size, pc) {
            (0x100, 1, 0x01B0_86B6) => return Ok(0x40),
            (0x102, 2, 0x01B0_86C6) => return Ok(0x0100),
            (0x104, 4, HAL_READ32) => return Ok(0x0001_0011),
            (0x108, 4, HAL_READ32) => return Ok(0x6),
            _ => {}
        }
        if size == 4 && pc == HAL_READ32 {
            if off == 0x184 {
                if let Some(c) = self.portsc_controls {
                    return Ok(c);
                }
            }
            if off == 0x144 {
                return Ok(if self.word & 1 != 0 { 0 } else { 0x1000 });
            }
            if off == 0x1A8 {
                return self.mode.read();
            }
            if let Some(v) = self.host_registers.get(&off) {
                return Ok(*v);
            }
        }
        if (off, size) != (0x140, 4) || !(pc == 0x01B0_873A || pc == HAL_READ32) {
            bail!("Unknown secondary USB read {off:#x}/{size} at {pc:#x}");
        }
        if self.reset_busy_reads_left != 0 {
            self.reset_busy_reads_left -= 1;
            return Ok(self.word | 2);
        }
        Ok(self.word)
    }
    pub fn write(&mut self, off: u32, size: u32, value: u32, pc: u32) -> R<()> {
        if (off, size, value, pc) == (0x184, 4, 0xC100_0000, HAL_WRITE32) && self.portsc_controls.is_none() {
            self.portsc_controls = Some(value & PORTSC_WRITABLE);
            return Ok(());
        }
        if (off, size, pc) == (0x184, 4, HAL_WRITE32) {
            if self.portsc_controls.is_none() || value & !(PORTSC_WRITABLE | PORTSC_W1C | 0x4) != 0 {
                bail!("Unsupported second-core PORTSC write {value:#x}");
            }
            if value & 0x4 != 0 {
                bail!("Second-core PORTSC port enable cannot be set by software");
            }
            self.portsc_controls = Some(value & PORTSC_WRITABLE);
            return Ok(());
        }
        if size == 4 && pc == HAL_WRITE32 && off != 0x140 {
            match off {
                0x1A8 => self.mode.write(value)?,
                0x154 => {
                    self.host_registers.insert(off, value & 0xFFFF_F000);
                }
                0x158 => {
                    self.host_registers.insert(off, value & 0xFFFF_FFE0);
                }
                0x148 if value & !0x3F == 0 => {
                    self.host_registers.insert(off, value);
                }
                0x180 if value & !0x1 == 0 => {
                    self.host_registers.insert(off, value);
                }
                0x144 if value & !0x3F == 0 => {}
                _ => bail!("Unknown secondary USB write {off:#x}/{size}={value:#x} at {pc:#x}"),
            }
            return Ok(());
        }
        if (off, size, pc) == (0x140, 4, HAL_WRITE32) && value != 0 && value != 2 && value & 2 == 0 && value & !0x08FF_0B3D == 0 {
            if self.reset_busy_reads_left != 0 {
                bail!("Second USB core command write while reset is pending");
            }
            self.word = value;
            return Ok(());
        }
        if (off, size, pc) == (0x140, 4, HAL_WRITE32) && (value == 0 || value == 2) {
            if self.reset_busy_reads_left != 0 {
                bail!("Second USB core command write while reset is pending");
            }
            if value == 2 {
                self.reset_busy_reads_left = 1;
            }
            self.word = 0;
            return Ok(());
        }
        if (off, size, pc) != (0x140, 4, 0x01B0_873E) || value != self.word | 0x0800_0000 {
            bail!("Unknown secondary USB write {off:#x}/{size}={value:#x} at {pc:#x}");
        }
        self.word = value;
        Ok(())
    }
}

crate::snap_struct!(UsbMode { word });
crate::snap_struct!(UsbStartup { phy_a68_word, otg_inputs, otg_controls, otg_status, otg_enable, mode, interrupt_mask,
                                 ahb_words, portsc_control_word, function_control, interface_control, phy_registers,
                                 viewport_word, reset_requested, reset_busy_reads_left, command_vendor_bits });
crate::snap_struct!(UsbSecondary { word, portsc_controls, mode, host_registers, reset_busy_reads_left });
