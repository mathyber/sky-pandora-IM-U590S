//! Host access to the phone's internal file system (EFS) through the firmware's own API
//! (options --efs-put / --efs-get / --efs-mkdir / --efs-ls; docs/THIRD_PARTY_RU.md).
//!
//! The jobs run the first time a guest task enters `efs_open`: the run stops there, the
//! emulator calls `malloc`, `efs_open`, `efs_write`/`efs_read`, `efs_close`, `free` (and
//! `efs_mkdir`, `efs_opendir`/`efs_readdir`/`efs_closedir`) in that task's context, then
//! restores every register and continues. That is what a DIAG EFS2 write would do on the
//! real phone, without a DIAG link. Interrupt service is held off during the nested calls.
use std::path::PathBuf;

/// Entry points (S0189128 symbol table; Thumb code).
pub const EFS_OPEN: u32 = 0x00EF_3FC6;
pub const EFS_READ: u32 = 0x00EF_40C6;
pub const EFS_WRITE: u32 = 0x00EF_4146;
pub const EFS_CLOSE: u32 = 0x00EF_428A;
pub const EFS_MKDIR: u32 = 0x00EF_3E92;
pub const EFS_OPENDIR: u32 = 0x00EF_4694;
pub const EFS_READDIR: u32 = 0x00EF_46AC;
pub const EFS_CLOSEDIR: u32 = 0x00EF_46C4;
pub const MALLOC: u32 = 0x011D_26E6;
pub const FREE: u32 = 0x011D_26B4;
/// First bytes of efs_open (`push {r0-r3}; push {r3-r7, lr}`): the hook only acts on this code.
pub const EFS_OPEN_BYTES: [u8; 4] = [0x0F, 0xB4, 0xF8, 0xB5];
/// Return address for nested calls: `fs_diag_opendir_handler`, never reached without DIAG.
pub const SENTINEL: u32 = 0x00BC_0160;

/// Open flags (Linux values, as in Qualcomm fs_fcntl.h). Assumed, checked by reading back.
pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_CREAT: u32 = 0o100;
pub const O_TRUNC: u32 = 0o1000;

#[derive(Clone, Debug)]
pub enum EfsJob {
    Put { host: PathBuf, guest: String },
    Get { guest: String, host: PathBuf },
    Mkdir { guest: String },
    List { guest: String },
}

impl EfsJob {
    /// `--efs-put HOST=GUEST`, `--efs-get GUEST=HOST`, `--efs-mkdir GUEST`, `--efs-ls GUEST`.
    pub fn parse(option: &str, value: &str) -> Result<EfsJob, String> {
        let bad = || format!("{option}: expected {}", if option == "--efs-put" { "HOST=GUEST" } else { "GUEST=HOST" });
        Ok(match option {
            "--efs-put" => {
                let (host, guest) = value.rsplit_once('=').ok_or_else(bad)?;
                EfsJob::Put { host: PathBuf::from(host), guest: guest.trim_start_matches('/').to_string() }
            }
            "--efs-get" => {
                let (guest, host) = value.split_once('=').ok_or_else(bad)?;
                EfsJob::Get { guest: guest.trim_start_matches('/').to_string(), host: PathBuf::from(host) }
            }
            "--efs-mkdir" => EfsJob::Mkdir { guest: value.trim_start_matches('/').to_string() },
            "--efs-ls" => EfsJob::List { guest: value.trim_start_matches('/').to_string() },
            _ => return Err(format!("unknown option {option}")),
        })
    }
}
