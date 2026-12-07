// SPDX-License-Identifier: AGPL-3.0-only
//! The process guards of the client: `secure_process` disables core dumps
//! and the binary calls it first, before anything else can run.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, process::Command};

use pigeon_client::startup::{StartupError, secure_process};
use pigeon_platform::{HardenError, Hardening, error_chain::chain_text};

/// The `Max core file size` soft and hard values from `/proc/self/limits`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test reads what the process left; the client itself reads no file (clippy.toml, form and read bans)"
)]
fn own_core_limits() -> (String, String) {
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_else(|| panic!("no core limit in {limits}"));
    let mut values = line["Max core file size".len()..].split_whitespace();
    (
        values.next().unwrap().to_owned(),
        values.next().unwrap().to_owned(),
    )
}

#[test]
fn secure_process_disables_core_dumps() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: /proc checks need Linux; run this test through ./dev");
        return;
    }
    let before = own_core_limits();
    if before.1 == "0" {
        eprintln!("note: hard RLIMIT_CORE is already 0 here; limit control skipped");
    }
    let hardening = secure_process().expect("start-up guards must pass without a key log");
    assert_eq!(hardening, Hardening::CoreDumpsDisabled);
    assert_eq!(own_core_limits(), ("0".to_owned(), "0".to_owned()));
}

#[test]
fn the_binary_runs_the_guards_first() {
    // With the variable set the binary stops with the guard's message: the
    // guard is reached before anything else in `main`.
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .env(
            "SSLKEYLOGFILE",
            "/tmp/pigeon-client-process-guards-keys.log",
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to start"), "{stderr}");
}

#[test]
fn a_key_log_refusal_is_a_typed_error() {
    // The error type carries the platform error and no value.
    let err = StartupError::from(pigeon_platform::KeyLogEnvSet);
    assert!(err.to_string().contains("SSLKEYLOGFILE"));
}

#[test]
fn a_refused_core_limit_prints_its_cause_once() {
    let err = StartupError::from(HardenError::SystemCall {
        step: "setrlimit(RLIMIT_CORE)",
        source: std::io::Error::other("refused by the test"),
    });
    assert_eq!(
        chain_text(&err),
        "cannot disable core dumps: setrlimit(RLIMIT_CORE): refused by the test"
    );
}
