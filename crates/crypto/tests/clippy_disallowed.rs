// SPDX-License-Identifier: AGPL-3.0-only
//! `clippy.toml` forbids `SystemTime::now` and `KyberPreKeyRecord::generate` in
//! this crate (card PS-014 criterion 4, spike S1).
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself, twice:
//!
//! - negative control: `examples/forbidden_calls.rs` calls both methods and
//!   must make clippy fail with exactly one `disallowed_methods` error each;
//! - positive control: the library itself must pass the same lint, with no
//!   warning about an unusable `clippy.toml` entry.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and, on a
//! cold target directory, compiles libsignal in check mode (a few minutes);
//! `just ci` runs `clippy` before the tests, so CI finds that cached.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

/// Runs `cargo clippy` for this package with `extra` arguments and the lint
/// denied, returning (success, stderr).
fn clippy(extra: &[&str]) -> (bool, String) {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let output = Command::new(env!("CARGO"))
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(manifest)
        .args(extra)
        .args(["--", "-A", "warnings", "-D", "clippy::disallowed_methods"])
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), stderr)
}

#[test]
fn the_forbidden_calls_example_is_refused_by_clippy() {
    let (success, stderr) = clippy(&[
        "--features",
        "lint-negative-controls",
        "--example",
        "forbidden_calls",
    ]);
    assert!(!success, "the negative control compiled clean:\n{stderr}");
    assert!(
        stderr.contains("disallowed method `std::time::SystemTime::now`"),
        "SystemTime::now was not reported:\n{stderr}"
    );
    assert!(
        stderr.contains("disallowed method `libsignal_protocol::KyberPreKeyRecord::generate`"),
        "KyberPreKeyRecord::generate was not reported:\n{stderr}"
    );
    let errors = stderr.matches("use of a disallowed method").count();
    assert_eq!(errors, 2, "one error per forbidden method:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_library_passes_the_disallowed_methods_lint() {
    let (success, stderr) = clippy(&["--lib"]);
    assert!(success, "the library calls a forbidden method:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}
