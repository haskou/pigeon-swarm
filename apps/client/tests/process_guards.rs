// SPDX-License-Identifier: AGPL-3.0-only
//! The process guards of the client: `secure_start` disables core dumps,
//! checks the random generator and refuses a key log, and the binary calls it
//! first, before anything else can run. The generator check is proved on the
//! real binary: `pigeon_platform::denying` runs the test's closure on a thread
//! under a seccomp filter that answers `EIO` to every `getrandom`, and the
//! child that closure starts inherits it. A refused generator ends the process
//! in `pigeon-crypto` (ADR 0013 section 3.6): `SIGABRT` and exactly one line on
//! standard error, with no prefix of the client. Where the platform cannot
//! build the filter (not Linux, or an architecture `seccompiler` does not
//! know) that test says so and returns.
//!
//! The cryptographic self-test (ADR 0001 section 2.15) is proved on the real
//! binary too, with a preloaded library that makes its Argon2id check fail.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    os::unix::process::ExitStatusExt as _,
    process::{Command, Output},
};

use pigeon_client::secure_start;
use pigeon_platform::{
    HardenError, Hardening, StartupError, denying::run_with_generator_failing,
    error_chain::chain_text,
};

const FIXED_LINE: &str = "the operating-system random generator failed\n";
/// The signal of `std::process::abort` on Linux (shell status 128 + 6 = 134).
const SIGABRT: i32 = 6;
/// An argument that is not in the list, for every start here: were a guard to
/// let the start go on, it would end there and not open the default profile of
/// the person at this computer.
const REFUSED_ARGUMENT: &str = "--planted-argument-7Q";
/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/nonexistent/pigeon-client-generator-check-keys.log";

/// The `Max core file size` soft and hard values from `/proc/self/limits`.
fn own_core_limits() -> (String, String) {
    let limits = pigeon_test_support::files::read_to_string("/proc/self/limits").unwrap();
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
    // Soft and hard limit 1, at which the kernel starts no dump program. A hard
    // limit that is already 0 cannot be raised and stays 0.
    let before = own_core_limits();
    let limit = if before.1 == "0" { "0" } else { "1" };
    let expected = (limit.to_owned(), limit.to_owned());
    if before == expected {
        eprintln!("note: RLIMIT_CORE is already {limit} here; limit control skipped");
    }
    let hardening = secure_start().expect("start-up guards must pass without a key log");
    assert_eq!(hardening, Hardening::CoreDumpsDisabled);
    assert_eq!(own_core_limits(), expected);
}

#[test]
fn the_binary_runs_the_guards_first() {
    // With the variable set the binary stops with the guard's message: the
    // guard is reached before anything else in `main`.
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg(REFUSED_ARGUMENT)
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

/// `pigeon-client` with a key log set on the child only, started from the
/// calling thread.
fn run() -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg(REFUSED_ARGUMENT)
        .env("SSLKEYLOGFILE", KEY_LOG_PATH)
        .output()
        .expect("cannot start pigeon-client")
}

#[test]
fn the_generator_check_runs_before_the_key_log_guard() {
    let output = match run_with_generator_failing(run) {
        Ok(output) => output,
        Err(reason) => {
            eprintln!("note: no generator failure here ({reason}); run this test through ./dev");
            return;
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), Some(SIGABRT), "{stderr}");
    assert_eq!(stderr, FIXED_LINE);
    assert!(output.stdout.is_empty(), "nothing on standard output");
    assert!(!stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert!(!stderr.contains(KEY_LOG_PATH), "{stderr}");
}

#[test]
fn without_the_filter_the_same_start_stops_at_the_key_log_guard() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the binary runs on Linux only; run this test through ./dev");
        return;
    }
    // Negative control: same binary and environment; only the filter is left
    // out, so the abort above comes from the failing generator.
    let output = run();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), None, "{stderr}");
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
}

/// `pigeon-client` with no key log, started with the variables of `extra`.
fn run_with(extra: &[(&str, &std::path::Path)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-client"))
        .arg(REFUSED_ARGUMENT)
        .env_remove("SSLKEYLOGFILE")
        .env_remove("LD_PRELOAD")
        .envs(extra.iter().copied())
        .output()
        .expect("cannot start pigeon-client")
}

#[test]
fn a_failed_self_test_stops_the_client_with_its_one_line() {
    let directory = tempfile::tempdir().unwrap();
    let Some(library) = pigeon_test_support::argon2_fault::build(directory.path()) else {
        return;
    };

    let output = run_with(&[("LD_PRELOAD", &library)]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "pigeon-client: the cryptographic self-test failed\n"
    );
    assert!(output.stdout.is_empty(), "nothing on standard output");
}

#[test]
fn without_the_fault_the_same_start_passes_the_self_test() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the binary runs on Linux only; run this test through ./dev");
        return;
    }
    let output = run_with(&[]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("argument"), "{stderr}");
    assert!(!stderr.contains("self-test"), "{stderr}");
}
