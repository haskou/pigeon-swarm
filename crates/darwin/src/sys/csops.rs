// SPDX-License-Identifier: AGPL-3.0-only
//! `csops(CS_OPS_STATUS)` and `csr_get_active_config`, exported by `libSystem` without a public
//! user header: declared by hand from the kernel prototype (`Kernel.framework/Headers/sys/
//! sysproto.h`, `csops(pid_t, uint32_t, user_addr_t, user_size_t)`) and XNU's
//! `bsd/sys/csr.h` (`int csr_get_active_config(csr_config_t *)`, `csr_config_t` = `uint32_t`).

use std::ffi::{c_int, c_uint, c_void};
use std::io;

/// `CS_OPS_STATUS` of `kern/cs_blobs.h`: return the code-signing flags of the process.
const CS_OPS_STATUS: c_uint = 0;

unsafe extern "C" {
    fn csops(pid: libc::pid_t, ops: c_uint, useraddr: *mut c_void, usersize: usize) -> c_int;
    fn csr_get_active_config(config: *mut u32) -> c_int;
}

pub(crate) fn status_of_this_process() -> io::Result<u32> {
    let pid = libc::pid_t::try_from(std::process::id())
        .map_err(|_| io::Error::other("the process id does not fit pid_t"))?;
    let mut flags: u32 = 0;
    // SAFETY: `CS_OPS_STATUS` writes one `uint32_t` to the address, and `flags` is a valid,
    // writable `u32` of exactly the size passed.
    let status = unsafe {
        csops(
            pid,
            CS_OPS_STATUS,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

pub(crate) fn active_integrity_config() -> io::Result<u32> {
    let mut config: u32 = 0;
    // SAFETY: the call writes one `csr_config_t` (`uint32_t`) to the address, and `config` is a
    // valid, writable `u32`.
    let status = unsafe { csr_get_active_config(&raw mut config) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(config)
}
