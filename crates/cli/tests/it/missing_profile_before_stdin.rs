// SPDX-License-Identifier: AGPL-3.0-only
//! PS-1546, with the real binary: `send`, `receive`, `add-contact`,
//! `answer-change`, `verify` and `reconfirm` refuse a path without a profile before they read standard
//! input, as `unlock` does (PS-1541). Each run gets a standard input that is a
//! pipe, held open by the test and never written: a command that read it first
//! would wait for the end of it and never exit. The tests assert no time limit;
//! a regression shows as a run that does not end.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    io::Read as _,
    path::Path,
    process::{Command, Stdio},
};

const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const NETWORK: &str = "7075626c6963";

/// Runs `command` (the name and the flags that follow `--profile <path>`) on a
/// profile path that holds no profile, with a standard input that stays open
/// and is never written, and checks the refusal: exit code 1, the
/// missing-profile text naming the path, nothing on standard output and nothing
/// made in the directory.
fn assert_refused_before_stdin(command: &str, flags: &[&str]) {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .arg(command)
        .arg("--profile")
        .arg(&profile)
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // Held until the command has ended: the write end stays open and unwritten.
    let held_stdin = child.stdin.take().unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();
    drop(held_stdin);

    assert_eq!(status.code(), Some(1), "{command}: {stderr}");
    assert!(
        stderr.contains(&missing_profile_text(&profile)),
        "{command}: {stderr}"
    );
    assert!(stdout.is_empty(), "{command}: {stdout}");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none(),
        "{command}: nothing was made"
    );
}

/// The refusal of a path without a profile, as `unlock` words it.
fn missing_profile_text(profile: &Path) -> String {
    format!(
        "no profile was found at {}; `create-identity` or `recover` makes one on this path",
        profile.display()
    )
}

#[test]
fn send_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin(
        "send",
        &[
            "--node",
            NODE_ADDRESS,
            "--network",
            NETWORK,
            "--to",
            "/nonexistent/ps1546.card",
        ],
    );
}

#[test]
fn receive_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin(
        "receive",
        &[
            "--node",
            NODE_ADDRESS,
            "--network",
            NETWORK,
            "--card-out",
            "/nonexistent/ps1546.card",
        ],
    );
}

#[test]
fn add_contact_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin("add-contact", &["--card", "/nonexistent/ps1546.card"]);
}

#[test]
fn answer_change_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin("answer-change", &["--change", "1", "--answer", "mine"]);
}

#[test]
fn verify_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin("verify", &["--card", "/nonexistent/ps1546.card"]);
}

#[test]
fn reconfirm_refuses_a_missing_profile_before_it_reads_standard_input() {
    assert_refused_before_stdin("reconfirm", &["--card", "/nonexistent/ps1546.card"]);
}
