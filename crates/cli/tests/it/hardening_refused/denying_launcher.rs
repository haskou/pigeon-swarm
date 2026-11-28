// SPDX-License-Identifier: AGPL-3.0-only
//! A launcher that makes the core-dump limit call fail, for
//! `tests/it/hardening_refused.rs`.
//!
//! This file is not a cargo target. The test compiles it with plain `rustc`.
//! Usage: `denying_launcher <deny|allow> <program> [argument...]`. With `deny` it
//! installs a seccomp filter that answers `EPERM` to `setrlimit` and `prlimit64`
//! on `RLIMIT_CORE` (the calls `harden_process` makes through `rustix`, which
//! issues raw system calls, so a preloaded library could not reach them) and
//! then replaces itself with the program: the product binary runs unchanged
//! under the filter, which a child inherits and cannot remove. With `allow` it
//! installs nothing, which is the control. Every other call, `RLIMIT_STACK`
//! included, passes. The numbers are those of x86-64 Linux.

use std::{
    ffi::{c_int, c_ulong},
    os::unix::process::CommandExt as _,
    process::{Command, ExitCode},
};

const PR_SET_SECCOMP: c_int = 22;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const SECCOMP_MODE_FILTER: c_ulong = 2;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const SYS_SETRLIMIT: u32 = 160;
const SYS_PRLIMIT64: u32 = 302;
const RLIMIT_CORE: u32 = 4;
const EPERM: u32 = 1;

// Offsets in `struct seccomp_data`: the call number, the architecture and the
// first two arguments (the low half of each is enough for a small resource id).
const OFFSET_NUMBER: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0: u32 = 16;
const OFFSET_ARG1: u32 = 24;

const LOAD_WORD: u16 = 0x20;
const JUMP_IF_EQUAL: u16 = 0x15;
const RETURN: u16 = 0x06;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_ALLOW: u32 = 0x7fff_0000;

#[repr(C)]
struct Instruction {
    code: u16,
    jump_true: u8,
    jump_false: u8,
    operand: u32,
}

#[repr(C)]
struct Program {
    length: u16,
    instructions: *const Instruction,
}

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
}

const fn step(code: u16, jump_true: u8, jump_false: u8, operand: u32) -> Instruction {
    Instruction {
        code,
        jump_true,
        jump_false,
        operand,
    }
}

/// The filter: wrong architecture is killed; `prlimit64` and `setrlimit` on
/// `RLIMIT_CORE` get `EPERM`; everything else is allowed.
const FILTER: [Instruction; 13] = [
    step(LOAD_WORD, 0, 0, OFFSET_ARCH),
    step(JUMP_IF_EQUAL, 1, 0, AUDIT_ARCH_X86_64),
    step(RETURN, 0, 0, RET_KILL_PROCESS),
    step(LOAD_WORD, 0, 0, OFFSET_NUMBER),
    step(JUMP_IF_EQUAL, 0, 2, SYS_PRLIMIT64),
    step(LOAD_WORD, 0, 0, OFFSET_ARG1),
    step(JUMP_IF_EQUAL, 4, 5, RLIMIT_CORE),
    step(JUMP_IF_EQUAL, 0, 4, SYS_SETRLIMIT),
    step(LOAD_WORD, 0, 0, OFFSET_ARG0),
    step(JUMP_IF_EQUAL, 1, 0, RLIMIT_CORE),
    step(RETURN, 0, 0, RET_ALLOW),
    step(RETURN, 0, 0, RET_ERRNO | EPERM),
    step(RETURN, 0, 0, RET_ALLOW),
];

fn install_filter() -> bool {
    let program = Program {
        length: FILTER.len() as u16,
        instructions: FILTER.as_ptr(),
    };
    let no_new_privileges = unsafe {
        prctl(
            PR_SET_NO_NEW_PRIVS,
            1 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    let installed = unsafe { prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const program) };
    no_new_privileges == 0 && installed == 0
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let (Some(mode), Some(program)) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: denying_launcher <deny|allow> <program> [argument...]");
        return ExitCode::from(2);
    };
    if mode == "deny" && !install_filter() {
        eprintln!("denying_launcher: the seccomp filter could not be installed");
        return ExitCode::from(3);
    }
    let failure = Command::new(program).args(arguments).exec();
    eprintln!("denying_launcher: the program did not start: {failure}");
    ExitCode::from(127)
}
