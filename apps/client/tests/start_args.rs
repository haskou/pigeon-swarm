// SPDX-License-Identifier: AGPL-3.0-only
//! The binary and its start arguments: a list that is neither empty nor exactly
//! `--profile-dir <path>` ends the process with one typed line on stderr and
//! no window.
//!
//! No test here starts the binary with a valid list: that opens the window and
//! never returns. No test of this crate starts it with an empty one: that opens
//! the real profile of the person at this computer.

use std::process::{Command, Output};

/// A home that is not there: a start that took a wrong list for an empty one
/// finds no default folder.
const NO_HOME: &str = "/nonexistent/pigeon-client-start-args";

/// Starts the binary with the given arguments and no key-log variable.
fn start(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .args(arguments)
        .env_remove("SSLKEYLOGFILE")
        .env("HOME", NO_HOME)
        .env("XDG_DATA_HOME", NO_HOME)
        .output()
        .unwrap_or_else(|error| panic!("cannot start pigeon-client: {error}"))
}

/// The one line the binary printed on stderr; the process must have failed with
/// the code of `main` and printed nothing on stdout. A start that went on to a
/// window has another code or more lines, or does not end.
fn refusal(arguments: &[&str]) -> String {
    let output = start(arguments);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{arguments:?} must not start the client: {output:?}"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_user_default_pair_alone_ends_the_start() {
    assert_eq!(
        refusal(&["-AnyKey", "value"]),
        "pigeon-client: argument 1 is not known: the only argument is --profile-dir <path>\n"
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
