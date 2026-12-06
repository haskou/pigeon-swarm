// SPDX-License-Identifier: AGPL-3.0-only
//! `sigaction(2)` for the fatal signals, and the handler that ends the process with `_exit(2)`,
//! through the declarations of `libc`.

use std::io;
use std::ptr;

use crate::process::{FATAL_SIGNALS, exit_status_for};

/// Ends the process at once with the status of `signal`. `_exit` is async-signal-safe
/// (`sigaction(2)`), touches no lock and runs no destructor or `atexit` handler.
extern "C" fn on_fatal_signal(signal: libc::c_int) {
    // SAFETY: `_exit` takes any status and does not return; it is on the list of functions a
    // signal handler may call.
    unsafe { libc::_exit(exit_status_for(signal)) }
}

pub(crate) fn exit_on_fatal_signals() -> io::Result<()> {
    let handler: extern "C" fn(libc::c_int) = on_fatal_signal;
    let mut mask: libc::sigset_t = 0;
    // SAFETY: `mask` is a valid `sigset_t` the call fills; it cannot fail on a valid pointer.
    let _ = unsafe { libc::sigfillset(&raw mut mask) };
    let action = libc::sigaction {
        sa_sigaction: handler as libc::sighandler_t,
        sa_mask: mask,
        sa_flags: libc::SA_ONSTACK,
    };
    for signal in FATAL_SIGNALS {
        // SAFETY: `action` is a fully initialised `sigaction` whose handler has the C signature
        // the kernel calls (`void (*)(int)`, no `SA_SIGINFO`); the old action is not asked for.
        let installed = unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) };
        if installed != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
