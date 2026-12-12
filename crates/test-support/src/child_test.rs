// SPDX-License-Identifier: AGPL-3.0-only
//! Runs one test of the calling test binary again, alone, in a child process.
//!
//! A test that changes state of the whole process (a resource limit, the
//! environment, a report-once flag) or watches the process end does that work
//! in a child: the same test binary, filtered to one test by its exact name,
//! with variables set or removed for the child only. The child test sees its
//! variable and does its work; in the plain run it returns at once. A filter
//! that matches no test still exits with success, so [`run_child_test`] reads
//! the summary of the harness and refuses any run but one passed test. The
//! variables carry markers and paths, never a secret.

use std::{
    ffi::OsStr,
    process::{Command, Output},
};

/// The harness arguments after the test name: match that name only, run the
/// test whether or not it is ignored, show its output, use one thread.
const HARNESS_ARGUMENTS: [&str; 4] = [
    "--exact",
    "--include-ignored",
    "--nocapture",
    "--test-threads=1",
];

/// Every summary line of the harness starts with this.
const SUMMARY_PREFIX: &str = "test result: ";

/// The start of the summary of a run in which one test ran and passed.
const ONE_PASSED: &str = "test result: ok. 1 passed; 0 failed; 0 ignored;";

/// A command that runs the test `exact_name` (its path below the crate root)
/// of this test binary alone, ignored or not, with its output shown. The
/// caller adds its variables and starts it: for a child that it talks to or
/// kills while it runs, which [`run_child_test`] cannot wait for.
///
/// # Panics
/// When the path of the running test binary cannot be read.
#[must_use]
pub fn child_test_command(exact_name: &str) -> Command {
    let binary = std::env::current_exe()
        .unwrap_or_else(|error| panic!("the path of the test binary: {error}"));
    let mut command = Command::new(binary);
    command.arg(exact_name).args(HARNESS_ARGUMENTS);
    command
}

/// Runs the test `exact_name` alone in a child process with each variable of
/// `env_set` set and each name of `env_removed` removed, asserts that the child
/// succeeded and ran exactly one test, and returns its output for the caller's
/// own checks.
///
/// # Panics
/// When the child cannot start, fails, or did not run exactly one test.
pub fn run_child_test<Value: AsRef<OsStr>>(
    exact_name: &str,
    env_set: &[(&str, Value)],
    env_removed: &[&str],
) -> Output {
    let mut command = child_test_command(exact_name);
    for (name, value) in env_set {
        command.env(name, value);
    }
    for name in env_removed {
        command.env_remove(name);
    }
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("the child of {exact_name} cannot start: {error}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the child of {exact_name} failed ({}): {stdout}\n{stderr}",
        output.status
    );
    assert!(
        ran_one_test(&stdout),
        "the child of {exact_name} did not run exactly one test (a name that matches \
         no test runs none): {stdout}"
    );
    output
}

/// True when the harness printed one summary and it counts one passed test and
/// no failed or ignored one.
fn ran_one_test(stdout: &str) -> bool {
    let mut summaries = stdout
        .lines()
        .filter(|line| line.starts_with(SUMMARY_PREFIX));
    matches!(
        (summaries.next(), summaries.next()),
        (Some(summary), None) if summary.starts_with(ONE_PASSED)
    )
}

#[cfg(test)]
mod tests {
    use std::panic::catch_unwind;

    use super::*;

    /// Set only in the children these tests start.
    const CHILD_VARIABLE: &str = "PIGEON_TEST_SUPPORT_CHILD";
    /// Set for the child by [`the_child_gets_the_set_variables_and_not_the_removed_ones`].
    const SET_VARIABLE: &str = "PIGEON_TEST_SUPPORT_SET";
    /// Set in every test process, so its absence in the child shows the removal.
    const REMOVED_VARIABLE: &str = "PATH";
    /// The line the reporting child prints after its work.
    const REPORT: &str = "child-test report:";
    /// The line the ignored child prints after its work.
    const IGNORED_REPORT: &str = "child-test ignored child ran";

    const REPORTING_CHILD: &str = "child_test::tests::reporting_child";
    const FAILING_CHILD: &str = "child_test::tests::failing_child";
    const IGNORED_CHILD: &str = "child_test::tests::ignored_child";

    fn in_a_child() -> bool {
        std::env::var_os(CHILD_VARIABLE).is_some()
    }

    /// The child side: prints what it sees of the two variables.
    #[test]
    fn reporting_child() {
        if !in_a_child() {
            return;
        }
        println!(
            "{REPORT} set={:?} removed_present={}",
            std::env::var_os(SET_VARIABLE),
            std::env::var_os(REMOVED_VARIABLE).is_some()
        );
    }

    /// The child side of [`a_child_test_that_fails_fails_the_helper`].
    #[test]
    fn failing_child() {
        assert!(!in_a_child(), "the child fails on purpose");
    }

    /// The child side of [`an_ignored_test_runs_in_the_child`].
    #[test]
    #[ignore = "runs only as the child of an_ignored_test_runs_in_the_child"]
    fn ignored_child() {
        if in_a_child() {
            println!("{IGNORED_REPORT}");
        }
    }

    fn stdout_of(output: &Output) -> String {
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The panic message of a call of the helper that must panic.
    fn refusal_of(exact_name: &str) -> String {
        let payload = catch_unwind(|| run_child_test(exact_name, &[(CHILD_VARIABLE, "1")], &[]))
            .expect_err("the helper refuses this child");
        *payload
            .downcast::<String>()
            .expect("a formatted panic message")
    }

    #[test]
    fn the_helper_passes_a_child_that_ran_its_one_test_and_returns_its_output() {
        let output = run_child_test(REPORTING_CHILD, &[(CHILD_VARIABLE, "1")], &[]);
        assert!(stdout_of(&output).contains(REPORT), "{output:?}");
    }

    #[test]
    fn the_child_gets_the_set_variables_and_not_the_removed_ones() {
        assert!(
            std::env::var_os(REMOVED_VARIABLE).is_some(),
            "the parent has the variable that the child must not have"
        );
        let output = run_child_test(
            REPORTING_CHILD,
            &[(CHILD_VARIABLE, "1"), (SET_VARIABLE, "for the child")],
            &[REMOVED_VARIABLE],
        );
        assert!(
            stdout_of(&output).contains(&format!(
                "{REPORT} set=Some(\"for the child\") removed_present=false"
            )),
            "{output:?}"
        );
    }

    /// The negative control: `--exact` on a name that matches nothing exits
    /// with success and runs zero tests, and the helper refuses that run.
    #[test]
    fn a_name_that_matches_no_test_fails_the_helper() {
        let message = refusal_of("child_test::tests::no_such_test");
        assert!(
            message.contains("did not run exactly one test"),
            "{message}"
        );
        assert!(message.contains("0 passed"), "{message}");
    }

    #[test]
    fn a_child_test_that_fails_fails_the_helper() {
        let message = refusal_of(FAILING_CHILD);
        assert!(message.contains("the child of"), "{message}");
        assert!(message.contains("failed"), "{message}");
        assert!(message.contains("the child fails on purpose"), "{message}");
    }

    #[test]
    fn an_ignored_test_runs_in_the_child() {
        let output = run_child_test(IGNORED_CHILD, &[(CHILD_VARIABLE, "1")], &[]);
        assert!(stdout_of(&output).contains(IGNORED_REPORT), "{output:?}");
    }

    #[test]
    fn the_command_names_the_test_and_the_harness_arguments() {
        let command = child_test_command(REPORTING_CHILD);
        let arguments: Vec<&OsStr> = command.get_args().collect();
        assert_eq!(
            arguments,
            [
                REPORTING_CHILD,
                "--exact",
                "--include-ignored",
                "--nocapture",
                "--test-threads=1"
            ]
        );
        assert_eq!(
            command.get_program(),
            std::env::current_exe()
                .expect("the test binary")
                .as_os_str()
        );
    }

    #[test]
    fn only_a_single_summary_of_one_passed_test_counts() {
        let one = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out";
        let rows = [
            (format!("running 1 test\n\n{one}\n"), true),
            (String::new(), false),
            (
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out"
                    .to_owned(),
                false,
            ),
            (
                "test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured".to_owned(),
                false,
            ),
            (
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured".to_owned(),
                false,
            ),
            (
                "test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured".to_owned(),
                false,
            ),
            (format!("{one}\n{one}\n"), false),
            (format!("child line {one}\n"), false),
        ];
        for (stdout, expected) in rows {
            assert_eq!(ran_one_test(&stdout), expected, "{stdout:?}");
        }
    }
}
