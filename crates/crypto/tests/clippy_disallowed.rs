// SPDX-License-Identifier: AGPL-3.0-only
//! `clippy.toml` forbids calls and types in this crate (PS-014 criterion 4,
//! spike S1; PS-098, ADR 0002 section 2.4).
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself:
//!
//! - negative controls: each example in `examples/` uses the forbidden items of
//!   one lint and must make clippy fail with exactly one error per entry;
//! - coverage: the entries of the controls and the entries of `clippy.toml` are
//!   compared in both directions, so an entry without a control (or a control
//!   without an entry) fails;
//! - positive control: the library itself must pass the same lints, with no
//!   warning about an unusable `clippy.toml` entry.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and, on a
//! cold target directory, compiles libsignal in check mode (a few minutes);
//! `just ci` runs `clippy` before the tests, so CI finds that cached.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

/// One negative-control example and what clippy must say about it.
struct Control {
    /// File stem under `examples/`.
    example: &'static str,
    /// The lint the example violates, without the `clippy::` prefix.
    lint: &'static str,
    /// How clippy names the item in its message (`method` or `type`).
    noun: &'static str,
    /// The `clippy.toml` entries the example uses, one error each.
    entries: &'static [&'static str],
    /// The other disallowed-list lint, allowed so the example can name the
    /// types its calls need.
    allowed_lint: Option<&'static str>,
}

/// Every control; `every_entry_of_clippy_toml_has_a_control` ties this list to
/// `clippy.toml` and to the `examples/` directory.
const CONTROLS: &[Control] = &[
    Control {
        example: "forbidden_calls",
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "std::time::SystemTime::now",
            "libsignal_protocol::KyberPreKeyRecord::generate",
        ],
        allowed_lint: None,
    },
    Control {
        example: "forbidden_argon2_calls",
        lint: "disallowed_methods",
        noun: "method",
        entries: &[
            "argon2::Argon2::hash_password_into",
            "argon2::Argon2::fill_memory",
            "password_hash::PasswordHasher::hash_password",
            "password_hash::PasswordHasher::hash_password_customized",
            "password_hash::PasswordVerifier::verify_password",
        ],
        allowed_lint: Some("disallowed_types"),
    },
    Control {
        example: "forbidden_argon2_types",
        lint: "disallowed_types",
        noun: "type",
        entries: &["argon2::Argon2", "argon2::Params", "argon2::ParamsBuilder"],
        allowed_lint: None,
    },
];

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Runs `cargo clippy` for this package with `extra` arguments and the lints
/// denied, returning (success, stderr).
fn clippy(extra: &[&str], denied: &[&str], allowed: &[&str]) -> (bool, String) {
    let mut lint_flags = vec!["-A".to_owned(), "warnings".to_owned()];
    for lint in denied {
        lint_flags.extend(["-D".to_owned(), format!("clippy::{lint}")]);
    }
    for lint in allowed {
        lint_flags.extend(["-A".to_owned(), format!("clippy::{lint}")]);
    }
    let output = Command::new(env!("CARGO"))
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(crate_directory().join("Cargo.toml"))
        .args(extra)
        .arg("--")
        .args(lint_flags)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.success(), stderr)
}

fn assert_control_fires(control: &Control) {
    let (success, stderr) = clippy(
        &[
            "--features",
            "lint-negative-controls",
            "--example",
            control.example,
        ],
        &[control.lint],
        control.allowed_lint.as_slice(),
    );
    assert!(
        !success,
        "the negative control {} compiled clean:\n{stderr}",
        control.example
    );
    for entry in control.entries {
        let reported = format!("disallowed {} `{entry}`", control.noun);
        assert_eq!(
            stderr.matches(&reported).count(),
            1,
            "{} must report `{entry}` exactly once:\n{stderr}",
            control.example
        );
    }
    let errors = stderr
        .matches(&format!("use of a disallowed {}", control.noun))
        .count();
    assert_eq!(
        errors,
        control.entries.len(),
        "one error per forbidden entry in {}:\n{stderr}",
        control.example
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_forbidden_clock_and_prekey_calls_are_refused_by_clippy() {
    assert_control_fires(&CONTROLS[0]);
}

#[test]
fn the_forbidden_argon2_calls_are_refused_by_clippy() {
    assert_control_fires(&CONTROLS[1]);
}

#[test]
fn the_forbidden_argon2_types_are_refused_by_clippy() {
    assert_control_fires(&CONTROLS[2]);
}

#[test]
fn the_library_passes_the_disallowed_lints() {
    let (success, stderr) = clippy(&["--lib"], &["disallowed_methods", "disallowed_types"], &[]);
    assert!(success, "the library uses a forbidden item:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

/// The `path = "..."` values of `clippy.toml`, in file order.
fn clippy_toml_paths() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| line.split_once("path = \""))
        .map(|(_, rest)| rest.split_once('"').expect("a closing quote").0.to_owned())
        .collect()
}

#[test]
fn every_entry_of_clippy_toml_has_a_control() {
    let configured = clippy_toml_paths();
    let configured_set: BTreeSet<&str> = configured.iter().map(String::as_str).collect();
    assert_eq!(
        configured.len(),
        configured_set.len(),
        "clippy.toml lists an entry twice: {configured:?}"
    );
    assert!(
        !configured.is_empty(),
        "no entry found in clippy.toml: the comparison would pass vacuously"
    );
    let controlled: Vec<&str> = CONTROLS
        .iter()
        .flat_map(|control| control.entries.iter().copied())
        .collect();
    let controlled_set: BTreeSet<&str> = controlled.iter().copied().collect();
    assert_eq!(
        controlled.len(),
        controlled_set.len(),
        "two controls use one entry: {controlled:?}"
    );
    let without_control: Vec<_> = configured_set.difference(&controlled_set).collect();
    let without_entry: Vec<_> = controlled_set.difference(&configured_set).collect();
    assert!(
        without_control.is_empty() && without_entry.is_empty(),
        "clippy.toml entries without a control: {without_control:?}; \
         controls without a clippy.toml entry: {without_entry:?}"
    );
}

#[test]
fn every_example_is_a_listed_control() {
    let on_disk: BTreeSet<String> = std::fs::read_dir(crate_directory().join("examples"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            assert_eq!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("rs"),
                "{} is not a Rust example",
                path.display()
            );
            path.file_stem().unwrap().to_string_lossy().into_owned()
        })
        .collect();
    let listed: BTreeSet<String> = CONTROLS
        .iter()
        .map(|control| control.example.to_owned())
        .collect();
    assert_eq!(on_disk, listed, "examples/ and CONTROLS differ");
}
