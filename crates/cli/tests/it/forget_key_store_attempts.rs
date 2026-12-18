// SPDX-License-Identifier: AGPL-3.0-only
//! `forget-key-store-attempts` with the real binary (spec section 3.15.7, "Remove
//! anyway"): its yes comes only from a person at a terminal, and no flag gives it.
//! Standard input is a pipe here, so every run is a refusal; the question, the
//! answer and the report are unit-tested over a scripted terminal in
//! `commands::forget_attempts::tests`. A terminal cannot be set up here without a
//! pseudo-terminal.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_test_support::files;

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
};

const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// A well-formed attempt list of one attempt of another boot, the layout of spec
/// section 3.3: version, count, origin, length, the 160-byte name.
fn an_attempt_list() -> Vec<u8> {
    let boot_tag = "0".repeat(32);
    let name = format!(
        "pigeon-swarm-t1:{boot_tag}{boot_tag}{:040x}{:040x}",
        0_u8, 1_u8
    );
    assert_eq!(name.len(), 160, "fixture");
    let mut list = vec![1, 1, 0x01];
    list.extend_from_slice(&160_u16.to_be_bytes());
    list.extend_from_slice(name.as_bytes());
    list
}

/// `forget-key-store-attempts` with `arguments` and `stdin` on a pipe.
fn run(arguments: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .arg("forget-key-store-attempts")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let mut pipe = child.stdin.take().unwrap();
    // A refused run may exit before it reads; a closed pipe is no failure here.
    let _ = pipe.write_all(stdin);
    drop(pipe);
    child.wait_with_output().unwrap()
}

/// The names of the files in `directory`, sorted.
pub(super) fn files_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// C1. A pipe on standard input is refused before the lock, before any file of
/// the path is opened or made: the list stays byte for byte and no `<db>.lock`
/// appears, though the typed line is `yes`.
#[test]
fn a_standard_input_that_is_not_a_terminal_refuses() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let list_path = directory.path().join("profile.db.t1-attempts");
    files::write(&list_path, an_attempt_list()).unwrap();

    let output = run(&["--profile", database.to_str().unwrap()], b"yes\n");

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "pigeon-cli: standard input is not a terminal: forget-key-store-attempts takes its yes \
         only from a person at a terminal, never from a pipe or a file; nothing was read or \
         changed\n"
    );
    assert_eq!(output.stdout, b"");
    assert_eq!(fs::read(&list_path).unwrap(), an_attempt_list());
    assert_eq!(files_in(directory.path()), ["profile.db.t1-attempts"]);
}

/// C2. No flag gives the yes, a password or a node: each is an unknown argument
/// (exit 2) and the path is not touched.
#[test]
fn a_yes_flag_is_an_unknown_argument() {
    for extra in [
        &["--yes"][..],
        &["--force"],
        &["--non-interactive"],
        &["--password-file", "f"],
        &["--node", NODE_ADDRESS],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let mut arguments = vec!["--profile", database.to_str().unwrap()];
        arguments.extend_from_slice(extra);

        let output = run(&arguments, b"yes\n");

        assert_eq!(output.status.code(), Some(2), "{extra:?}");
        assert_eq!(output.stdout, b"", "{extra:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unexpected argument"),
            "{extra:?}"
        );
        assert!(files_in(directory.path()).is_empty(), "{extra:?}");
    }
}

/// The profile path is required.
#[test]
fn a_missing_profile_flag_is_a_usage_error() {
    let output = run(&[], b"yes\n");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stdout, b"");
}
