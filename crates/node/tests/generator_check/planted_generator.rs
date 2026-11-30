// SPDX-License-Identifier: AGPL-3.0-only
//! A planted bad random generator for `tests/generator_check.rs` (ADR 0013
//! section 3.7), a copy of `crates/cli/tests/generator_check/planted_generator.rs`: the
//! `source-scope` guard refuses an `include_str!` outside the crate directory.
//! The modes and variable names stay equal to the original.
//!
//! This file is not a cargo target. The test compiles it with plain `rustc` into
//! a shared object and loads it into the real `pigeon-node` binary with
//! `LD_PRELOAD`, so the binary under test is the product binary with no seam in
//! it. The object shadows the C library's `getrandom`, which is where the
//! `getrandom` crate reads the operating-system generator on Linux.
//!
//! The mode comes from the environment variable `PIGEON_PS934_PLANT_MODE`:
//!
//! - `zero`: every byte is zero;
//! - `constant`: every byte is `0xa5`, so two blocks are equal;
//! - `failing`: the call fails with `EIO`;
//! - `counter`: distinct, non-zero bytes on every call (the control: a healthy
//!   generator, so the plant alone stops nothing).
//!
//! `PIGEON_PS934_PLANT_DUMPABLE_OUT`, when set, names a file created by the
//! first call of any kind with the value of `prctl(PR_GET_DUMPABLE)` at that
//! moment, to show that no draw happens before the hardening.

use std::{
    ffi::{c_int, c_uint, c_ulong, c_void},
    fs::OpenOptions,
    io::Write as _,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

const PR_GET_DUMPABLE: c_int = 3;
const EIO: c_int = 5;
const CONSTANT_BYTE: u8 = 0xa5;

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn __errno_location() -> *mut c_int;
}

/// Set by the first call, so the recording below runs once and a draw made by
/// the recording itself cannot recurse.
static FIRST_CALL_SEEN: AtomicBool = AtomicBool::new(false);
/// Number of calls that asked for bytes, the seed of the `counter` mode.
static FILLED_CALLS: AtomicU64 = AtomicU64::new(0);

fn record_dumpable_once() {
    if FIRST_CALL_SEEN.swap(true, Ordering::SeqCst) {
        return;
    }
    let Some(path) = std::env::var_os("PIGEON_PS934_PLANT_DUMPABLE_OUT") else {
        return;
    };
    let dumpable = unsafe { prctl(PR_GET_DUMPABLE, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) };
    if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(path) {
        let _ = write!(file, "{dumpable}");
    }
}

/// Replaces `getrandom(2)` for the process that preloads this object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getrandom(buffer: *mut c_void, length: usize, _flags: c_uint) -> isize {
    record_dumpable_once();
    // The `getrandom` crate makes one empty call to find out whether the
    // function exists.
    if length == 0 {
        return 0;
    }
    let mode = std::env::var("PIGEON_PS934_PLANT_MODE").unwrap_or_default();
    if mode == "failing" {
        unsafe { *__errno_location() = EIO };
        return -1;
    }
    let call = FILLED_CALLS.fetch_add(1, Ordering::SeqCst);
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length) };
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = match mode.as_str() {
            "zero" => 0,
            "constant" => CONSTANT_BYTE,
            _ => {
                // Distinct between calls and inside a call, never all zero.
                (call as u8)
                    .wrapping_mul(37)
                    .wrapping_add(index as u8)
                    .wrapping_add(1)
            }
        };
    }
    length as isize
}
