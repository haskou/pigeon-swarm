// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-client` refuses to start with `SSLKEYLOGFILE` set.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/tmp/pigeon-client-key-log-env-keys.log";

fn run(key_log: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-client"));
    // A start with no argument would open the default profile of the person.
    command.arg("--planted-argument-7Q");
    match key_log {
        Some(value) => command.env("SSLKEYLOGFILE", value),
        None => command.env_remove("SSLKEYLOGFILE"),
    };
    command.output().expect("cannot start pigeon-client")
}

#[test]
fn a_key_log_variable_stops_the_process_with_a_clear_error() {
    let output = run(Some(KEY_LOG_PATH));
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
    assert!(!stderr.contains(KEY_LOG_PATH), "the value is never printed");
}

#[test]
fn an_empty_key_log_variable_also_stops_the_process() {
    assert!(!run(Some("")).status.success());
}

#[test]
fn without_the_key_log_variable_the_start_goes_on_to_the_arguments() {
    // Negative control: same binary, only the variable removed. The guard
    // passes, and the start ends at the next check, the start arguments: every
    // run here has one that is not in the list, so that no window opens.
    let output = run(None);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert_eq!(
        stderr,
        "pigeon-client: argument 1 is not known: the only argument is --profile-dir <path>\n"
    );
    assert!(!output.status.success());
}
