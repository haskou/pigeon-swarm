// SPDX-License-Identifier: AGPL-3.0-only
//! `ptrace(2)` through the declaration of `libc` (`PT_DENY_ATTACH`, and for the tests
//! `PT_ATTACHEXC` and `PT_DETACH`).

use std::io;
use std::ptr;

pub(crate) fn deny_attach() -> io::Result<()> {
    // SAFETY: `PT_DENY_ATTACH` reads no pid, address or data argument (`ptrace(2)`); a NULL
    // address is what the manual passes. The call changes only a flag of this process, or, if
    // this process is already traced, the kernel ends it (status 45, `ENOTSUP`); it touches no
    // memory of this process either way.
    let denied = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, ptr::null_mut(), 0) };
    if denied != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn attach_and_detach(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: `PT_ATTACHEXC` reads only the pid; the address and data arguments are unused. The
    // kernel checks the right to attach; a refusal is an error return.
    let attached = unsafe { libc::ptrace(libc::PT_ATTACHEXC, pid, ptr::null_mut(), 0) };
    if attached != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a valid place for the one value `waitpid` writes; the traced process
    // stops after the attach, so the wait returns.
    let _ = unsafe { libc::waitpid(pid, &raw mut status, libc::WUNTRACED) };
    // SAFETY: `PT_DETACH` of a process this one traces; the address 1 means "continue where it
    // stopped" (`ptrace(2)`) and is never dereferenced.
    let detached = unsafe { libc::ptrace(libc::PT_DETACH, pid, ptr::without_provenance_mut(1), 0) };
    if detached != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
