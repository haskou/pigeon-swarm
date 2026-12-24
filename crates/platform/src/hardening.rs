// SPDX-License-Identifier: AGPL-3.0-only
//! Process hardening at start-up: no core dumps (ADR 0001 section 2.7.2 item 4).
//!
//! That item requires core dumps to be off for every process that holds
//! secrets. First, the target must be admitted ([`crate::target_gate`]): Linux
//! and macOS are, `wasm32` is outside the rule, and every other native target
//! gets [`HardenError::TargetRefused`] before any system call. What the
//! hardening does on each platform once its target is admitted:
//!
//! | Platform | Behaviour |
//! |---|---|
//! | Linux, Android | Three steps. (1) `setrlimit(RLIMIT_CORE, 1, 1)`: soft **and hard** limit 1, so the process cannot raise it again and children inherit it. At 1 the kernel starts no dump program (measured on Linux 7.3.8) and writes no core file (read in the kernel source, not measured). A hard limit that is already 0 stays 0. (2) Write 0 to `/proc/self/coredump_filter`: a dump of a program that the process starts holds no process memory. A failure of this step is ignored and not reported. (3) `prctl(PR_SET_DUMPABLE, 0)`: the kernel refuses to produce a core dump for a non-dumpable process, whatever `RLIMIT_CORE` and `core_pattern` say. Result: [`Hardening::CoreDumpsDisabled`]. |
//! | macOS, iOS, the BSDs | `setrlimit(RLIMIT_CORE, 0, 0)`, soft and hard limit zero. There is no `prctl`; the limit is honoured because these systems write core files directly. Result: [`Hardening::CoreDumpsDisabled`]. |
//! | Windows | **No-op**, [`Hardening::Unsupported`]. Windows has no `RLIMIT_CORE`; crash dumps come from Windows Error Reporting, controlled by machine or user registry policy (`LocalDumps`), not by the process. Closing that needs a Win32 call (`SetErrorMode`, `unsafe`) through a safe wrapper crate. |
//! | `wasm32` (web client) | **No-op**, [`Hardening::Unsupported`]. The browser sandbox owns the address space; there is no core dump of the page's memory that the code could control. |
//!
//! Why the limit is 1 on Linux and not 0, why the filter comes before
//! `PR_SET_DUMPABLE`, what was measured and what is left: ADR 0001 section 2.12.
//!
//! On Linux and Android the process also raises its soft `RLIMIT_MEMLOCK` to
//! the hard limit, so the locked buffers of the secret types (ADR 0001 section
//! 2.7.1 rule 11) lock up to what the host allows, not up to a lower soft
//! default.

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
    #[error("cannot disable core dumps: {step}")]
    SystemCall {
        /// The call that failed.
        step: &'static str,
        /// What the operating system answered.
        source: io::Error,
    },
}

/// Disables core dumps for the current process and, on Linux and Android,
/// raises the soft `RLIMIT_MEMLOCK` to the hard limit. Call it first thing in
/// `main`, before any secret exists and before any thread is started.
///
/// It is idempotent. Lowering a limit and clearing `dumpable` never need
/// privileges, and a hard core limit that is already 0 is kept, so a failure is
/// unexpected and the caller should treat it as fatal for a process that holds
/// secrets. A refused raise of the memory-lock limit and a dump filter that
/// cannot be written are ignored, never an error.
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
    let hardening = disable_core_dumps()?;
    raise_memory_lock_limit();
    Ok(hardening)
}

/// Raises the soft `RLIMIT_MEMLOCK` to the hard limit (ADR 0001 section 2.7.1
/// rule 11). Raising a soft limit up to the hard one needs no privilege. A
/// refusal is ignored: past the limit a secret buffer takes the heap form, and
/// the locked-memory port writes its one report line.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn raise_memory_lock_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let hard = getrlimit(Resource::Memlock).maximum;
    let _ignored = setrlimit(
        Resource::Memlock,
        Rlimit {
            current: hard,
            maximum: hard,
        },
    );
}

/// Elsewhere the limit is left as it is.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn raise_memory_lock_limit() {}

/// The core limit of a hardened process: a program it starts is dumpable again,
/// and 1 is the one value at which the kernel starts no dump program (ADR 0001
/// section 2.12).
#[cfg(any(target_os = "linux", target_os = "android"))]
const CORE_LIMIT: u64 = 1;
/// The core limit of a hardened process: these systems write core files directly.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const CORE_LIMIT: u64 = 0;

/// Sets the core limit to [`CORE_LIMIT`]. `EPERM` means that the hard limit is
/// already 0 and may not be raised; it stays 0.
#[cfg(unix)]
fn limit_core_dumps() -> rustix::io::Result<()> {
    match set_core_limit(CORE_LIMIT) {
        Err(rustix::io::Errno::PERM) => set_core_limit(0),
        answer => answer,
    }
}

/// Sets the soft and the hard `RLIMIT_CORE` to `value`.
#[cfg(unix)]
fn set_core_limit(value: u64) -> rustix::io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(value),
            maximum: Some(value),
        },
    )
}

/// Empties the dump filter, which a program this process starts inherits: its
/// dump then holds no process memory, whatever the core pattern and the limit
/// are. A failure is ignored: the process itself is held by `PR_SET_DUMPABLE`
/// and a program it starts by the core limit (ADR 0001 section 2.12).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn empty_dump_filter() {
    let _ignored = pigeon_fsio::core_filter::exclude_own_memory();
}

#[cfg(unix)]
fn disable_core_dumps() -> Result<Hardening, HardenError> {
    limit_core_dumps().map_err(|errno| HardenError::SystemCall {
        step: "setrlimit(RLIMIT_CORE)",
        source: errno.into(),
    })?;

    // Before `PR_SET_DUMPABLE`: after it the kernel refuses the write.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    empty_dump_filter();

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

#[cfg(any(test, feature = "test-support"))]
pub mod denying;

#[cfg(all(test, target_os = "linux"))]
mod memlock_tests;

#[cfg(test)]
mod target_tests;

#[cfg(test)]
#[cfg(target_os = "linux")]
mod core_limit_tests;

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

    /// The soft and the hard `RLIMIT_CORE` of this process.
    pub(super) fn core_limit() -> (Option<u64>, Option<u64>) {
        let limit = getrlimit(Resource::Core);
        (limit.current, limit.maximum)
    }

    /// The limit `harden_process` leaves, and another value for the control.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EXPECTED_AND_OTHER: (u64, u64) = (1, 0);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const EXPECTED_AND_OTHER: (u64, u64) = (0, 1);

    #[test]
    fn harden_process_sets_the_core_limit_and_nothing_raises_it_again() {
        let _turn = serial();
        let (expected, other) = EXPECTED_AND_OTHER;
        let (_, hard) = core_limit();
        if hard == Some(0) {
            eprintln!("note: skipped, the hard RLIMIT_CORE is already 0 here");
            return;
        }
        // Control: the soft limit starts at another value and reads back as
        // that value, so the limit below is the work of `harden_process`.
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(other),
                maximum: hard,
            },
        )
        .expect("the soft limit moves below the hard one");
        assert_eq!(core_limit().0, Some(other));

        let outcome = harden_process().expect("harden_process");
        assert_eq!(outcome, Hardening::CoreDumpsDisabled);
        assert_eq!(core_limit(), (Some(expected), Some(expected)));

        assert!(
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(expected + 1),
                    maximum: Some(expected + 1),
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
        assert_eq!(core_limit(), (Some(expected), Some(expected)));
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

    #[test]
    fn a_failed_system_call_names_its_step_and_leaves_its_cause_to_the_source() {
        use std::error::Error as _;

        let error = HardenError::SystemCall {
            step: "setrlimit(RLIMIT_CORE)",
            source: io::Error::other("refused by the test"),
        };
        assert_eq!(
            error.to_string(),
            "cannot disable core dumps: setrlimit(RLIMIT_CORE)"
        );
        assert_eq!(
            error.source().map(ToString::to_string),
            Some("refused by the test".to_owned())
        );
    }
}
