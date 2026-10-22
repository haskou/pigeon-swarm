// SPDX-License-Identifier: AGPL-3.0-only
//! PS-097: `pigeon-cli` refuses to start with `SSLKEYLOGFILE` set.

use std::process::{Command, Output};

/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/tmp/pigeon-ps097-keys.log";

fn run(key_log: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    // `--help` exits 0 when the guard lets the process through.
    command.arg("--help");
    match key_log {
        Some(value) => command.env("SSLKEYLOGFILE", value),
        None => command.env_remove("SSLKEYLOGFILE"),
    };
    command.output().expect("cannot start pigeon-cli")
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
fn without_the_key_log_variable_the_process_runs() {
    // Negative control: same binary and arguments, only the variable removed.
    let output = run(None);
    assert!(output.status.success(), "{output:?}");
}
