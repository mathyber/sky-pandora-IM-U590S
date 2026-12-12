//! Minimal safe-ish wrapper over the Unicorn 2 C API (only what the emulator uses).
//! Constants match the Python binding in .venv (unicorn 2.1.4).
#![allow(dead_code)]

use std::ffi::c_void;

pub type UcErr = u32;
#[repr(C)]
pub struct UcEngine {
    _private: [u8; 0],
}
pub type UcHook = usize;

pub const UC_ARCH_ARM: u32 = 1;
pub const UC_MODE_ARM: u32 = 0;
pub const UC_PROT_ALL: u32 = 7;
pub const UC_HOOK_INTR: i32 = 1;
pub const UC_HOOK_CODE: i32 = 4;
pub const UC_HOOK_BLOCK: i32 = 8;
pub const UC_HOOK_MEM_INVALID: i32 = 1008;
pub const UC_HOOK_MEM_WRITE: i32 = 1 << 11;
pub const UC_CTL_CPU_MODEL: u32 = 7;
pub const UC_CTL_IO_WRITE: u32 = 1;
pub const UC_CPU_ARM_926: i32 = 0;
pub const UC_MEM_READ_UNMAPPED: i32 = 19;
pub const UC_MEM_WRITE_UNMAPPED: i32 = 20;
pub const UC_MEM_FETCH_UNMAPPED: i32 = 21;
pub const UC_ERR_INSN_INVALID: u32 = 10;

pub const REG_CPSR: i32 = 3;
pub const REG_LR: i32 = 10;
pub const REG_PC: i32 = 11;
pub const REG_SP: i32 = 12;
pub const REG_SPSR: i32 = 13;
pub const REG_R0: i32 = 66;
pub const REG_CP_REG: i32 = 139;

#[link(name = "unicorn", kind = "raw-dylib")]
extern "C" {
    fn uc_open(arch: u32, mode: u32, uc: *mut *mut UcEngine) -> UcErr;
    fn uc_close(uc: *mut UcEngine) -> UcErr;
    fn uc_strerror(code: UcErr) -> *const std::ffi::c_char;
    fn uc_ctl(uc: *mut UcEngine, control: u32, ...) -> UcErr;
    fn uc_mem_map(uc: *mut UcEngine, address: u64, size: usize, perms: u32) -> UcErr;
    fn uc_mem_write(uc: *mut UcEngine, address: u64, bytes: *const c_void, size: usize) -> UcErr;
    fn uc_mem_read(uc: *mut UcEngine, address: u64, bytes: *mut c_void, size: usize) -> UcErr;
    fn uc_reg_read(uc: *mut UcEngine, regid: i32, value: *mut c_void) -> UcErr;
    fn uc_reg_write(uc: *mut UcEngine, regid: i32, value: *const c_void) -> UcErr;
    fn uc_emu_start(uc: *mut UcEngine, begin: u64, until: u64, timeout: u64, count: usize) -> UcErr;
    fn uc_emu_stop(uc: *mut UcEngine) -> UcErr;
    fn uc_hook_add(uc: *mut UcEngine, hh: *mut UcHook, kind: i32, callback: *mut c_void,
                   user_data: *mut c_void, begin: u64, end: u64, ...) -> UcErr;
    fn uc_mem_unmap(uc: *mut UcEngine, address: u64, size: usize) -> UcErr;
    fn uc_mmio_map(uc: *mut UcEngine, address: u64, size: usize, read_cb: *mut c_void, user_read: *mut c_void,
                   write_cb: *mut c_void, user_write: *mut c_void) -> UcErr;
    fn uc_context_alloc(uc: *mut UcEngine, context: *mut *mut c_void) -> UcErr;
    fn uc_context_save(uc: *mut UcEngine, context: *mut c_void) -> UcErr;
    fn uc_context_restore(uc: *mut UcEngine, context: *mut c_void) -> UcErr;
    fn uc_context_free(context: *mut c_void) -> UcErr;
    fn uc_mem_regions(uc: *mut UcEngine, regions: *mut *mut MemRegion, count: *mut u32) -> UcErr;
    fn uc_free(mem: *mut c_void) -> UcErr;
}

/// MMIO read callback: returns the value for (offset, size).
pub type MmioRead = extern "C" fn(uc: *mut UcEngine, offset: u64, size: u32, user: *mut c_void) -> u64;
/// MMIO write callback.
pub type MmioWrite = extern "C" fn(uc: *mut UcEngine, offset: u64, size: u32, value: u64, user: *mut c_void);

#[derive(Debug)]
pub struct Error(pub UcErr);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = unsafe { std::ffi::CStr::from_ptr(uc_strerror(self.0)) };
        write!(f, "{} (UC error {})", text.to_string_lossy(), self.0)
    }
}
impl std::error::Error for Error {}

fn check(code: UcErr) -> Result<(), Error> {
    if code == 0 { Ok(()) } else { Err(Error(code)) }
}

pub struct Context(*mut c_void);
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { uc_context_free(self.0) };
    }
}

/// ARM CP15 register access record (uc_arm_cp_reg).
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct CpReg {
    pub cp: u32,
    pub is64: u32,
    pub sec: u32,
    pub crn: u32,
    pub crm: u32,
    pub opc1: u32,
    pub opc2: u32,
    pub val: u64,
}

/// uc_mem_region: inclusive [begin, end].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemRegion {
    pub begin: u64,
    pub end: u64,
    pub perms: u32,
}

/// Raw engine handle. Hooks receive this pointer; `Engine::from_raw` gives a non-owning view.
pub struct Engine {
    pub raw: *mut UcEngine,
    owned: bool,
}

impl Drop for Engine {
    fn drop(&mut self) {
        if self.owned {
            unsafe { uc_close(self.raw) };
        }
    }
}

impl Engine {
    pub fn new_arm926() -> Result<Engine, Error> {
        let mut raw = std::ptr::null_mut();
        check(unsafe { uc_open(UC_ARCH_ARM, UC_MODE_ARM, &mut raw) })?;
        let engine = Engine { raw, owned: true };
        // UC_CTL_WRITE(UC_CTL_CPU_MODEL, 1 argument)
        let code = (UC_CTL_IO_WRITE << 30) | (1 << 26) | UC_CTL_CPU_MODEL;
        check(unsafe { uc_ctl(engine.raw, code, UC_CPU_ARM_926 as std::ffi::c_int) })?;
        Ok(engine)
    }

    /// Non-owning view for use inside hooks.
    pub fn from_raw(raw: *mut UcEngine) -> Engine {
        Engine { raw, owned: false }
    }

    pub fn mem_map(&self, address: u64, size: usize) -> Result<(), Error> {
        check(unsafe { uc_mem_map(self.raw, address, size, UC_PROT_ALL) })
    }
    pub fn mem_write(&self, address: u64, data: &[u8]) -> Result<(), Error> {
        check(unsafe { uc_mem_write(self.raw, address, data.as_ptr() as *const c_void, data.len()) })
    }
    pub fn mem_read(&self, address: u64, out: &mut [u8]) -> Result<(), Error> {
        check(unsafe { uc_mem_read(self.raw, address, out.as_mut_ptr() as *mut c_void, out.len()) })
    }
    pub fn read_u32(&self, address: u64) -> Result<u32, Error> {
        let mut b = [0u8; 4];
        self.mem_read(address, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn reg(&self, id: i32) -> u32 {
        let mut v: u64 = 0;
        unsafe { uc_reg_read(self.raw, id, &mut v as *mut u64 as *mut c_void) };
        v as u32
    }
    pub fn set_reg(&self, id: i32, value: u32) {
        let v: u64 = value as u64;
        unsafe { uc_reg_write(self.raw, id, &v as *const u64 as *const c_void) };
    }
    pub fn cp15(&self, crn: u32, crm: u32, opc1: u32, opc2: u32) -> u32 {
        let mut reg = CpReg { cp: 15, crn, crm, opc1, opc2, ..Default::default() };
        unsafe { uc_reg_read(self.raw, REG_CP_REG, &mut reg as *mut CpReg as *mut c_void) };
        reg.val as u32
    }
    pub fn set_cp15(&self, crn: u32, crm: u32, opc1: u32, opc2: u32, value: u32) {
        let reg = CpReg { cp: 15, crn, crm, opc1, opc2, val: value as u64, ..Default::default() };
        unsafe { uc_reg_write(self.raw, REG_CP_REG, &reg as *const CpReg as *const c_void) };
    }
    pub fn start(&self, begin: u32, count: usize) -> Result<(), Error> {
        check(unsafe { uc_emu_start(self.raw, begin as u64, 0xFFFF_FFFF, 0, count) })
    }
    pub fn start_until(&self, begin: u32, until: u32, count: usize) -> Result<(), Error> {
        check(unsafe { uc_emu_start(self.raw, begin as u64, until as u64, 0, count) })
    }
    pub fn mem_unmap(&self, address: u64, size: usize) -> Result<(), Error> {
        check(unsafe { uc_mem_unmap(self.raw, address, size) })
    }
    /// # Safety
    /// `user` must outlive the engine.
    pub unsafe fn mmio_map(&self, address: u64, size: usize, read: MmioRead, write: MmioWrite, user: *mut c_void) -> Result<(), Error> {
        check(uc_mmio_map(self.raw, address, size, read as *mut c_void, user, write as *mut c_void, user))
    }
    /// Saved CPU context (registers); dropped with uc_context_free.
    pub fn context_save(&self) -> Result<Context, Error> {
        let mut raw = std::ptr::null_mut();
        check(unsafe { uc_context_alloc(self.raw, &mut raw) })?;
        check(unsafe { uc_context_save(self.raw, raw) })?;
        Ok(Context(raw))
    }
    pub fn context_restore(&self, context: &Context) -> Result<(), Error> {
        check(unsafe { uc_context_restore(self.raw, context.0) })
    }
    /// Mapped regions (RAM and MMIO windows).
    pub fn mem_regions(&self) -> Result<Vec<MemRegion>, Error> {
        let (mut raw, mut count) = (std::ptr::null_mut(), 0u32);
        check(unsafe { uc_mem_regions(self.raw, &mut raw, &mut count) })?;
        let out = unsafe { std::slice::from_raw_parts(raw, count as usize) }.to_vec();
        unsafe { uc_free(raw as *mut c_void) };
        Ok(out)
    }
    /// Drop translated code and the soft TLB (after guest memory or MMU state was replaced).
    pub fn flush_caches(&self) -> Result<(), Error> {
        // UC_CTL_WRITE(UC_CTL_TB_FLUSH = 10, 0) and UC_CTL_WRITE(UC_CTL_TLB_FLUSH = 11, 0)
        check(unsafe { uc_ctl(self.raw, (UC_CTL_IO_WRITE << 30) | 10) })?;
        check(unsafe { uc_ctl(self.raw, (UC_CTL_IO_WRITE << 30) | 11) })
    }
    pub fn stop(&self) {
        unsafe { uc_emu_stop(self.raw) };
    }

    /// # Safety
    /// `callback` must have the C signature Unicorn expects for `kind`; `user_data` must outlive the engine.
    pub unsafe fn hook_raw(&self, kind: i32, callback: *mut c_void, user_data: *mut c_void,
                           begin: u64, end: u64) -> Result<UcHook, Error> {
        let mut handle: UcHook = 0;
        check(uc_hook_add(self.raw, &mut handle, kind, callback, user_data, begin, end))?;
        Ok(handle)
    }
}
