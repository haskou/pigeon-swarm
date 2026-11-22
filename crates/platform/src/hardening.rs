// SPDX-License-Identifier: AGPL-3.0-only
//! Process hardening at start-up: no core dumps (spec §3.4.4).
//!
//! A core dump writes the whole address space of a crashed process to disk
//! (or streams it to a helper program), and the secret types (`Seed`,
//! `IdentityPrivateKey`, `Password`) live in that address space. Spec §3.4.4
//! therefore requires core dumps to be off for every process that holds
//! secrets.
//!
//! # What each platform does
//!
//! First, the target must be admitted ([`crate::target_gate`]): every native
//! target but Linux gets [`HardenError::TargetRefused`] before any system call,
//! so the process exits before it holds a secret. The table says what the
//! hardening itself does on each platform once its target is admitted (today
//! Linux, and `wasm32`, which is outside the rule).
//!
//! | Platform | Behaviour |
//! |---|---|
//! | Linux, Android | Two steps. (1) `setrlimit(RLIMIT_CORE, 0, 0)`: soft **and hard** limit zero, so the process cannot raise it again and children inherit it. (2) `prctl(PR_SET_DUMPABLE, 0)`: the kernel refuses to produce a core dump for a non-dumpable process, whatever `RLIMIT_CORE` and `core_pattern` say. Result: [`Hardening::CoreDumpsDisabled`]. |
//! | macOS, iOS, the BSDs | `setrlimit(RLIMIT_CORE, 0, 0)` as above. There is no `prctl`; the limit is honoured because these systems write core files directly. Result: [`Hardening::CoreDumpsDisabled`]. |
//! | Windows | **No-op**, [`Hardening::Unsupported`]. Windows has no `RLIMIT_CORE`; crash dumps come from Windows Error Reporting, controlled by machine or user registry policy (`LocalDumps`), not by the process. Closing that needs a Win32 call (`SetErrorMode`, `unsafe`) through a safe wrapper crate; tracked as a follow-up. |
//! | `wasm32` (web client) | **No-op**, [`Hardening::Unsupported`]. The browser sandbox owns the address space; there is no core dump of the page's memory that the code could control. |
//!
//! # Why `RLIMIT_CORE = 0` is not enough on Linux
//!
//! When `/proc/sys/kernel/core_pattern` starts with `|` (systemd-coredump,
//! apport and most desktop distributions), the kernel pipes the dump to a
//! helper program. For a pipe the kernel **ignores `RLIMIT_CORE`**, with one
//! exception: the value 1 is a recursion guard that makes the kernel refuse
//! (a limit of 0 does *not* stop the dump). The full memory image is then
//! streamed to the handler, which stores it (often readable by the admin or
//! by the user through `coredumpctl`). The limit is kept as defence in depth
//! (it is the control that works for a plain file pattern, on macOS and the
//! BSDs, and it is inherited by children); the control that closes the pipe
//! case is the `dumpable` attribute.
//!
//! `PR_SET_DUMPABLE = 0` marks the process non-dumpable. The kernel produces
//! no core dump for it (file pattern or pipe) and also refuses `ptrace` attach
//! and `/proc/<pid>/mem` access from other processes of the same uid, which
//! protects the secrets from a same-uid attacker as a side effect.
//!
//! Known limits, none of which this function can fix:
//!
//! - **The process can still read its own `/proc/self`** (the kernel lets a
//!   process act on its own thread group), so self-introspection and
//!   `/proc/self/status` keep working. An unprivileged process of the same uid
//!   cannot attach with `ptrace` or read `/proc/<pid>/mem`, which is the point
//!   (it also means a debugger cannot attach to a hardened release build).
//! - **`dumpable` is not inherited across `execve`.** A child that runs a new
//!   program is dumpable again (the kernel resets it); only the
//!   `RLIMIT_CORE` zero reaches it. A process that spawns helpers which hold
//!   secrets must call [`harden_process`] in them too.
//! - **Credential changes and setuid programs reset it.** `setuid`/`setgid`
//!   family calls and executing a set-user-ID program reset `dumpable` to the
//!   value of `/proc/sys/fs/suid_dumpable`. With `suid_dumpable = 2`
//!   ("suidsafe") the kernel then dumps the process, readable by root only,
//!   even though it was non-dumpable before; with `0` (the default) it stays
//!   off. So call [`harden_process`] *after* any credential change. A host
//!   with `suid_dumpable = 2` is an administrator's choice and is outside
//!   this function; the call is idempotent so it can be repeated.
//! - A process killed by `SIGKILL` (for example the OOM killer) never dumps
//!   core anyway, and swap or hibernation images are not core dumps (they are
//!   covered by locked allocation, ADR 0001 §2.7 rule 11).
//!
//! This crate keeps `unsafe_code = "forbid"`: both system calls go through
//! `rustix`, whose `setrlimit` and `prctl` wrappers are safe functions.

use std::io;

use crate::target_gate::{self, ClearedTarget, TargetRefused};

/// What [`harden_process`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Hardening {
    /// Core dumps are off for this process (and, for the limit, its children).
    CoreDumpsDisabled,
    /// This platform has no process-level control; nothing was changed.
    /// The caller should log it once (without any secret) and continue.
    Unsupported,
}

/// Why [`harden_process`] refused; the process must exit.
#[derive(Debug, thiserror::Error)]
pub enum HardenError {
    /// This native target is not admitted ([`crate::target_gate`]): nothing
    /// was changed. Prints the one line of [`TargetRefused`] and nothing else.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// The operating system refused one of the hardening calls.
    #[error("cannot disable core dumps: {step}: {source}")]
    SystemCall {
        /// The call that failed.
        step: &'static str,
        /// What the operating system answered.
        source: io::Error,
    },
}

/// Disables core dumps for the current process. Call it first thing in
/// `main`, before any secret exists and before any thread is started.
///
/// It is idempotent. Lowering a limit and clearing `dumpable` never need
/// privileges, so a failure is unexpected and the caller should treat it as
/// fatal for a process that holds secrets.
///
/// # Errors
///
/// [`HardenError::TargetRefused`] on a native target the rule does not admit
/// ([`crate::target_gate`]), before any system call;
/// [`HardenError::SystemCall`] when `setrlimit` or `prctl(PR_SET_DUMPABLE)`
/// fails.
pub fn harden_process() -> Result<Hardening, HardenError> {
    harden_after(target_gate::clear_this_build())
}

/// [`harden_process`] with the clearance of the target given: the refusal is
/// the first statement, before any system call.
fn harden_after(clearance: Result<ClearedTarget, TargetRefused>) -> Result<Hardening, HardenError> {
    let _cleared = clearance.map_err(HardenError::TargetRefused)?;
    disable_core_dumps()
}

#[cfg(unix)]
fn disable_core_dumps() -> Result<Hardening, HardenError> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|errno| HardenError::SystemCall {
        step: "setrlimit(RLIMIT_CORE)",
        source: errno.into(),
    })?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|errno| HardenError::SystemCall {
            step: "prctl(PR_SET_DUMPABLE)",
            source: errno.into(),
        })?;

    Ok(Hardening::CoreDumpsDisabled)
}

#[cfg(not(unix))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the unix version"
)]
fn disable_core_dumps() -> Result<Hardening, HardenError> {
    Ok(Hardening::Unsupported)
}

#[cfg(test)]
mod target_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    use std::sync::{Mutex, PoisonError};

    /// The tests change process-wide state (limits, `dumpable`); `cargo test`
    /// runs them as threads of one process, so they take turns.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn core_limit() -> (Option<u64>, Option<u64>) {
        let limit = getrlimit(Resource::Core);
        (limit.current, limit.maximum)
    }

    #[test]
    fn harden_process_sets_the_core_limit_to_zero() {
        let _turn = serial();
        // Negative control: put the limit at 1 byte first (lowering from
        // "unlimited" needs no privileges), then read it back. This proves
        // that `getrlimit` reflects real changes, so the final `(0, 0)` below
        // cannot come from a reader that always answers zero. If the hard
        // limit is already zero the baseline cannot be raised and the final
        // assertion holds trivially for the environment; say so loudly.
        let (_, hard) = core_limit();
        if hard == Some(0) {
            eprintln!("note: hard RLIMIT_CORE is already 0 here; control skipped");
        } else {
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(1),
                    maximum: hard,
                },
            )
            .expect("lower the soft limit to 1");
            assert_eq!(core_limit().0, Some(1));
        }

        let outcome = harden_process().expect("harden_process");
        assert_eq!(outcome, Hardening::CoreDumpsDisabled);
        assert_eq!(core_limit(), (Some(0), Some(0)));

        // The hard limit is zero too, so the process cannot raise it again.
        assert!(
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(1),
                    maximum: Some(1),
                },
            )
            .is_err(),
            "the limit must not be raisable"
        );

        // Idempotent.
        assert_eq!(
            harden_process().expect("second call"),
            Hardening::CoreDumpsDisabled
        );
        assert_eq!(core_limit(), (Some(0), Some(0)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn harden_process_makes_the_process_not_dumpable() {
        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

        let _turn = serial();
        // Control: make the process dumpable first and read it back, so the
        // `NotDumpable` below cannot come from a getter that always answers
        // the same or from a process that started non-dumpable. Going back to
        // dumpable needs no privilege (the kernel allows 0 and 1).
        set_dumpable_behavior(DumpableBehavior::Dumpable).expect("make dumpable");
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::Dumpable,
            "control: the getter sees a real change"
        );

        let outcome = harden_process().expect("harden_process");
        assert_eq!(outcome, Hardening::CoreDumpsDisabled);
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::NotDumpable
        );

        // Idempotent.
        assert_eq!(
            harden_process().expect("second call"),
            Hardening::CoreDumpsDisabled
        );
        assert_eq!(
            dumpable_behavior().expect("PR_GET_DUMPABLE"),
            DumpableBehavior::NotDumpable
        );

        // Documented limit: the process can still read its own `/proc/self`.
        let status = std::fs::read_to_string("/proc/self/status")
            .expect("a non-dumpable process still reads its own /proc/self");
        assert!(status.contains("Name:"));
        let own_fds = std::fs::read_dir("/proc/self/fd")
            .expect("and lists its own descriptors")
            .count();
        assert!(own_fds > 0);
    }
}
