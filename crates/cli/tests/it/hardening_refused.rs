// SPDX-License-Identifier: AGPL-3.0-only
//! The line `pigeon-cli` prints when the operating system refuses to disable
//! core dumps shows the cause once.
//!
//! The binary under test is the real `pigeon-cli`; there is no seam in it. The
//! refusal comes from outside: `pigeon_platform::denying` runs the
//! test's closure on a thread under a seccomp filter that answers `EPERM` to
//! the core-limit calls, and the child that closure starts inherits it. Where
//! the platform cannot build that filter (not Linux, or an architecture
//! `seccompiler` does not know) the test says so and returns.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

use pigeon_platform::denying::run_with_core_limit_denied;

/// `pigeon-cli --help`, started from the calling thread.
fn run() -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .arg("--help")
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-cli")
}

#[test]
fn a_refused_core_limit_prints_the_step_and_its_cause_once() {
    let output = match run_with_core_limit_denied(run) {
        Ok(output) => output,
        Err(reason) => {
            eprintln!("note: no core-limit denial here ({reason}); run this test through ./dev");
            return;
        }
    };

    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "nothing on standard output");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "pigeon-cli: cannot disable core dumps: setrlimit(RLIMIT_CORE): \
         Operation not permitted (os error 1)\n"
    );
}

#[test]
fn without_the_filter_the_same_start_succeeds() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the binary runs on Linux only; run this test through ./dev");
        return;
    }
    // Negative control: same binary, arguments and environment; only the
    // filter is left out.
    let output = run();

    assert!(output.status.success(), "{output:?}");
}
