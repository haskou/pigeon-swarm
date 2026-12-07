// SPDX-License-Identifier: AGPL-3.0-only
//! The binary and its start arguments: a list that is not exactly
//! `--profile-dir <path>` ends the process with one typed line on stderr,
//! before any window.
//!
//! No test here starts the binary with a valid list: that opens the window and
//! never returns.

use std::process::{Command, Output};

/// Starts the binary with the given arguments and no key-log variable.
fn start(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .args(arguments)
        .env_remove("SSLKEYLOGFILE")
        .output()
        .unwrap_or_else(|error| panic!("cannot start pigeon-client: {error}"))
}

/// The one line the binary printed on stderr; the process must have failed and
/// printed nothing on stdout.
fn refusal(arguments: &[&str]) -> String {
    let output = start(arguments);
    assert!(
        !output.status.success(),
        "{arguments:?} must not start the client"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn no_argument_ends_the_start_with_the_missing_folder_line() {
    assert_eq!(
        refusal(&[]),
        "pigeon-client: no profile folder: start with --profile-dir <path>\n"
    );
}

#[test]
fn the_argument_without_a_path_ends_the_start() {
    assert_eq!(
        refusal(&["--profile-dir"]),
        "pigeon-client: --profile-dir needs a path after it\n"
    );
}

#[test]
fn an_empty_path_ends_the_start() {
    assert_eq!(
        refusal(&["--profile-dir", ""]),
        "pigeon-client: the path after --profile-dir is empty\n"
    );
}

#[test]
fn a_repeated_argument_ends_the_start() {
    assert_eq!(
        refusal(&["--profile-dir", "a", "--profile-dir", "b"]),
        "pigeon-client: --profile-dir is given more than once\n"
    );
}

#[test]
fn an_unknown_argument_ends_the_start_and_is_not_echoed() {
    let stderr = refusal(&["--planted-argument-7Q"]);
    assert_eq!(
        stderr,
        "pigeon-client: argument 1 is not known: the only argument is --profile-dir <path>\n"
    );
    assert!(!stderr.contains("planted"), "{stderr}");
}

#[test]
fn an_extra_user_default_pair_ends_the_start() {
    // The window system of macOS would read `-AnyKey value` as a setting of its own.
    assert_eq!(
        refusal(&["--profile-dir", "some-folder", "-AnyKey", "value"]),
        "pigeon-client: argument 3 is not known: the only argument is --profile-dir <path>\n"
    );
}

#[test]
fn the_guards_run_before_the_arguments_are_read() {
    // With the key-log variable set and a wrong argument list, the line is the
    // one of the guard: the arguments were not looked at yet.
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg("--planted-argument-7Q")
        .env("SSLKEYLOGFILE", "/tmp/pigeon-client-start-args.log")
        .output()
        .unwrap_or_else(|error| panic!("cannot start pigeon-client: {error}"));
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("argument 1"), "{stderr}");
    assert!(!stderr.contains("--profile-dir"), "{stderr}");
}
