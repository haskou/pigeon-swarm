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
//! The cryptographic self-test (ADR 0001 section 2.15) is last. This crate
//! stays a leaf: both checks are functions the caller passes.

use crate::{HardenError, Hardening, KeyLogEnvSet, harden_process, refuse_key_log_env};

/// The cryptographic self-test gave a wrong answer (ADR 0001 section 2.15).
/// The text names no check and no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the cryptographic self-test failed")]
pub struct SelfTestFailed;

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
    /// A known answer was wrong: no key may be handled by this process.
    #[error(transparent)]
    SelfTest(#[from] SelfTestFailed),
}

/// Refuses a platform that is not admitted and disables core dumps (both in
/// [`harden_process`]), runs `check_generator`, refuses a `SSLKEYLOGFILE`
/// environment, then runs `self_test`.
///
/// Returns what the hardening did, so `main` can report an unsupported
/// platform once it can write.
///
/// A refused generator is not an error value: the check aborts the process
/// with the one fixed line of ADR 0013 section 3.6, so no caller can swallow
/// it. Passing a check that does nothing removes that guard.
///
/// # Errors
/// [`StartupError`] when any other guard fails; the process must exit.
pub fn secure_process(
    check_generator: fn(),
    self_test: fn() -> Result<(), SelfTestFailed>,
) -> Result<Hardening, StartupError> {
    let hardening = harden_process()?;
    check_generator();
    refuse_key_log_env()?;
    self_test()?;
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
    const SELF_TEST_LINE: &str = "SELF-TEST-RAN";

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

    /// A self-test that reports its call and refuses.
    fn failing_self_test() -> Result<(), SelfTestFailed> {
        println!("{SELF_TEST_LINE}");
        Err(SelfTestFailed)
    }

    /// Runs only inside the child started by the tests below.
    #[test]
    fn child_runs_secure_process_and_reports() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        match secure_process(report_hardening_state, failing_self_test) {
            Ok(_) => println!("OUTCOME=started"),
            Err(error) => println!("OUTCOME={error}"),
        }
    }

    /// Re-runs this test binary with `SSLKEYLOGFILE` set or removed on the
    /// child only (setting it in-process needs `unsafe`, which this crate
    /// forbids).
    fn child_output(key_log: bool) -> String {
        let mut variables = vec![(CHILD_MARKER, "1")];
        let mut removed = Vec::new();
        if key_log {
            variables.push((crate::KEY_LOG_ENV, "/nonexistent/keys.log"));
        } else {
            removed.push(crate::KEY_LOG_ENV);
        }
        let output =
            pigeon_test_support::child_test::run_child_test(CHILD_TEST, &variables, &removed);
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn a_failed_self_test_refuses_the_start_after_the_generator_check() {
        let stdout = child_output(false);

        let generator = stdout.find(MARKER_PREFIX).expect("the generator check ran");
        let self_test = stdout.find(SELF_TEST_LINE).expect("the self-test ran");
        assert!(generator < self_test, "{stdout}");
        assert!(
            stdout.contains("OUTCOME=the cryptographic self-test failed"),
            "{stdout}"
        );
    }

    #[test]
    fn the_check_runs_after_core_dumps_are_off_and_before_the_key_log_refusal() {
        let stdout = child_output(true);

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
        let refusal = KeyLogEnvSet.to_string();
        assert!(stdout.contains(&format!("OUTCOME={refusal}")), "{stdout}");
        assert!(!stdout.contains(SELF_TEST_LINE), "{stdout}");
    }
}
