// SPDX-License-Identifier: AGPL-3.0-only
//! Runs one unit test of this crate in a child process, for the tests that
//! change state of the whole process (a resource limit, the core-dump state,
//! a report-once flag). The child is the same test binary, filtered to one
//! test by its exact name, with one variable set so that the child test does
//! its work; without the variable the child test returns at once, so the plain
//! test run passes it. The variable holds no secret.
//!
//! Compiled on Linux only, the one target of its callers, so it is never dead
//! code on another target.

use std::process::Output;

/// Runs the test `exact_name` (its path below the crate root) in a child
/// process with `variable` set to `value`, asserts that the child succeeded
/// and really ran that one test, and returns its output for the caller's own
/// checks.
pub(crate) fn run_child_test(exact_name: &str, variable: &str, value: &str) -> Output {
    let output = pigeon_test_support::files::command(std::env::current_exe().expect("test binary"))
        .args([exact_name, "--exact", "--nocapture", "--test-threads=1"])
        .env(variable, value)
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "child failed: {stdout}\n{stderr}");
    assert!(
        stdout.contains("1 passed"),
        "the child ran the test: {stdout}"
    );
    output
}
