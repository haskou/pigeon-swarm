// SPDX-License-Identifier: AGPL-3.0-only
//! Test support: shows whether a product path asked for the seed hedge of its
//! root key (ADR 0013 section 3.2, row 3).
//!
//! The root key constructor that takes the seed reads the wall clock once per
//! process, for the process start time of the hedge context, and refuses a
//! clock that reads before 1970. The constructor without a seed never reads it
//! (both are in `pigeon_crypto::local_protection`). A product path
//! given a clock before 1970 therefore fails exactly when it hedges, which the
//! root key itself cannot tell a test (it is secret and random). The start time
//! is read on the first hedged value of a process only, so a test runs the
//! check in a fresh child process of the test binary, as `crypto` does for its
//! abort cases.

use std::{
    process::{Command, Output},
    time::{Duration, UNIX_EPOCH},
};

use pigeon_platform::clock::{Clock, ManualClock, WallClock};

/// The environment variable that tells a child process which case to run.
const CASE_VARIABLE: &str = "PIGEON_SDK_HEDGE_PROBE_CASE";

/// The line a child prints when its checks passed, so a parent can tell a
/// child that ran from one whose test name matched nothing.
pub(crate) const PASSED_LINE: &str = "hedge probe child: passed";

/// A wall clock that reads one second before 1970.
pub(crate) fn clock_before_1970() -> WallClock {
    let before = UNIX_EPOCH
        .checked_sub(Duration::from_secs(1))
        .expect("a system time before 1970 exists");
    ManualClock::at(before).wall_clock()
}

/// A wall clock that reads a plausible date, 2026-10-29.
pub(crate) fn clock_in_2026() -> WallClock {
    ManualClock::at(UNIX_EPOCH + Duration::from_hours(498_120)).wall_clock()
}

/// The case a child process was started for, or `None` in the parent run, where
/// the child entry test does nothing.
pub(crate) fn child_case() -> Option<String> {
    std::env::var(CASE_VARIABLE).ok()
}

/// Runs the test `child_test` of this test binary in a new process for `case`
/// and checks that it passed.
///
/// # Panics
/// When the process cannot start, fails, or did not print [`PASSED_LINE`].
pub(crate) fn run_child(child_test: &str, case: &str) {
    // The test harness is started by its path, so the first argument is the
    // path of this very test binary.
    let test_binary = std::env::args_os()
        .next()
        .expect("the test binary is started with its path");
    let output: Output = Command::new(test_binary)
        .args([child_test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CASE_VARIABLE, case)
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(PASSED_LINE),
        "case {case}: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_clocks_read_either_side_of_1970() {
        assert!(clock_before_1970().now() < UNIX_EPOCH);
        assert!(clock_in_2026().now() > UNIX_EPOCH);
    }
}
