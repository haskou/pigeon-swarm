// SPDX-License-Identifier: AGPL-3.0-only
//! The line `pigeon-cli` prints when the operating system refuses to disable
//! core dumps shows the cause once.
//!
//! The binary under test is the real `pigeon-cli`; there is no seam in it. The
//! refusal comes from outside: `denying_launcher.rs` is compiled with plain
//! `rustc`, installs a seccomp filter that answers `EPERM` to the core-limit
//! call, and starts the binary under it. Linux on x86-64 only (the system call
//! numbers of the filter), as the binary itself runs only on Linux.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    path::PathBuf,
    process::{Command, Output},
};

use tempfile::TempDir;

use crate::test_files;

/// The filter names the system calls of x86-64 Linux: other targets run no test
/// here and say so. Run these tests through `./dev`.
fn runs_here() -> bool {
    if std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64" {
        return true;
    }
    eprintln!("note: the denying launcher needs x86-64 Linux; run this test through ./dev");
    false
}

/// The launcher, built into a directory that lives as long as this.
struct Launcher {
    _directory: TempDir,
    program: PathBuf,
}

/// Compiles `denying_launcher.rs`. A missing or failing `rustc` is a test
/// failure, never a skip.
fn build_launcher() -> Launcher {
    let directory = tempfile::tempdir().unwrap();
    let program = directory.path().join("denying_launcher");
    // Embedded and written out, so the test reads no file of the repository.
    let source = directory.path().join("denying_launcher.rs");
    test_files::write(
        &source,
        include_str!("hardening_refused/denying_launcher.rs"),
    )
    .unwrap();
    let output = Command::new("rustc")
        .args(["--edition", "2024"])
        .arg("-o")
        .arg(&program)
        .arg(source)
        .output()
        .expect("cannot start rustc");
    assert!(
        output.status.success(),
        "the launcher did not build: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Launcher {
        _directory: directory,
        program,
    }
}

/// `pigeon-cli --help` started by the launcher in `mode`.
fn run(launcher: &Launcher, mode: &str) -> Output {
    Command::new(&launcher.program)
        .arg(mode)
        .arg(env!("CARGO_BIN_EXE_pigeon-cli"))
        .arg("--help")
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start the launcher")
}

#[test]
fn a_refused_core_limit_prints_the_step_and_its_cause_once() {
    if !runs_here() {
        return;
    }
    let output = run(&build_launcher(), "deny");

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
    if !runs_here() {
        return;
    }
    // Negative control: same launcher, binary and arguments; only the filter
    // is left out.
    let output = run(&build_launcher(), "allow");

    assert!(output.status.success(), "{output:?}");
}
