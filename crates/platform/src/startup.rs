// SPDX-License-Identifier: AGPL-3.0-only
//! The process guards every binary that holds secrets runs before anything
//! else, in one function so the order has one home (ADR 0013 section 3.7).
//!
//! [`secure_process`] is the first call of `main`: before the command line is
//! parsed, before an async runtime starts its worker threads (`harden_process`
//! asks to run before any thread exists) and before any transport is built (a
//! `SSLKEYLOGFILE` read by a TLS stack must never find a configured key log).
//! Core dumps go off first, because the generator check that follows ends the
//! process with an abort when the operating-system generator is broken
//! (ADR 0013 section 3.6); `harden_process` draws nothing, so it can run first.
//! This crate stays a leaf: the check is a `fn()` the caller passes.

use crate::{HardenError, Hardening, KeyLogEnvSet, harden_process, refuse_key_log_env};

/// Why a process refused to start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// This platform is not admitted ([`crate::target_gate`]), or core dumps
    /// could not be disabled (ADR 0001 section 2.7.2 item 4).
    #[error(transparent)]
    Harden(#[from] HardenError),
    /// `SSLKEYLOGFILE` is set; TLS session secrets could reach a file.
    #[error(transparent)]
    KeyLog(#[from] KeyLogEnvSet),
}

/// Refuses a platform that is not admitted and disables core dumps (both in
/// [`harden_process`]), runs `check_generator`, then refuses a
/// `SSLKEYLOGFILE` environment.
///
/// Returns what the hardening did, so `main` can report an unsupported
/// platform once it can write.
///
/// A refused generator is not an error value: the check aborts the process
/// with the one fixed line of ADR 0013 section 3.6, so no caller can swallow
/// it. Passing a check that does nothing removes that guard.
///
/// # Errors
/// [`StartupError`] when either of the two other guards fails; the process
/// must exit.
pub fn secure_process(check_generator: fn()) -> Result<Hardening, StartupError> {
    let hardening = harden_process()?;
    check_generator();
    refuse_key_log_env()?;
    Ok(hardening)
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tests {
    use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

    use super::*;

    const CHILD_MARKER: &str = "PIGEON_STARTUP_ORDER_CHILD";
    const CHILD_TEST: &str = "startup::tests::child_runs_secure_process_and_reports";
    const MARKER_PREFIX: &str = "CHECK-SAW=";

    /// The generator check of the child: it cannot capture, so it prints what
    /// the process looks like at the moment it is called.
    fn report_hardening_state() {
        let limit = getrlimit(Resource::Core);
        let dumpable = dumpable_behavior().expect("PR_GET_DUMPABLE");
        println!(
            "{MARKER_PREFIX}core={:?}/{:?} not_dumpable={}",
            limit.current,
            limit.maximum,
            dumpable == DumpableBehavior::NotDumpable
        );
    }

    /// Runs only inside the child started by the test below.
    #[test]
    fn child_runs_secure_process_and_reports() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let outcome = secure_process(report_hardening_state);
        println!("OUTCOME={}", outcome.is_ok());
    }

    /// Re-runs this test binary with `SSLKEYLOGFILE` set on the child only
    /// (setting it in-process needs `unsafe`, which this crate forbids).
    fn child_output() -> String {
        let output = pigeon_test_support::child_test::run_child_test(
            CHILD_TEST,
            &[
                (CHILD_MARKER, "1"),
                (crate::KEY_LOG_ENV, "/nonexistent/keys.log"),
            ],
            &[],
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn the_check_runs_after_core_dumps_are_off_and_before_the_key_log_refusal() {
        let stdout = child_output();

        let saw = stdout
            .lines()
            .find_map(|line| line.split_once(MARKER_PREFIX).map(|(_, rest)| rest))
            .unwrap_or_else(|| panic!("the check never ran before the refusal: {stdout}"));
        // A hard limit that is already 0 stays 0 (`harden_process`).
        let limit = u64::from(getrlimit(Resource::Core).maximum != Some(0));
        assert_eq!(
            saw,
            format!("core=Some({limit})/Some({limit}) not_dumpable=true")
        );
        assert!(stdout.contains("OUTCOME=false"), "{stdout}");
    }
}
