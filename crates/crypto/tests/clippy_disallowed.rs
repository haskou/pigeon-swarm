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

/// The crates whose `clippy.toml` entries must never carry `allow-invalid`
/// while `argon2` is a normal dependency (PS-098 security review, PS-021).
const ARGON2_PATH_ROOTS: &[&str] = &["argon2::", "password_hash::"];

/// What [`allow_invalid_violations`] found wrong, one line per problem.
///
/// `allow-invalid = true` tells clippy to accept a path it cannot resolve. That
/// was needed while `argon2` was only an optional dependency (PS-098); once it
/// is a normal dependency the key only hides a misspelled path, so an entry
/// that names nothing would silently forbid nothing. The check reads the real
/// TOML (not text patterns) and fails loudly on input it cannot judge.
fn allow_invalid_violations(cargo_toml: &str, clippy_toml: &str) -> Vec<String> {
    let manifest: toml::Table = cargo_toml.parse().expect("Cargo.toml parses as TOML");
    let config: toml::Table = clippy_toml.parse().expect("clippy.toml parses as TOML");
    let dependencies = manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .expect("Cargo.toml has a [dependencies] table");
    let argon2_is_normal = match dependencies.get("argon2") {
        None => false,
        Some(toml::Value::Table(spec)) => !spec
            .get("optional")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false),
        Some(toml::Value::String(_)) => true,
        Some(other) => panic!("unexpected form of the argon2 dependency: {other}"),
    };
    let mut violations = Vec::new();
    let mut argon2_entries = 0;
    for list in ["disallowed-methods", "disallowed-types"] {
        let entries = config
            .get(list)
            .and_then(toml::Value::as_array)
            .unwrap_or_else(|| panic!("clippy.toml has no `{list}` array"));
        for entry in entries {
            let entry = entry
                .as_table()
                .unwrap_or_else(|| panic!("`{list}` entry is not a table: {entry}"));
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .unwrap_or_else(|| panic!("`{list}` entry without a string path: {entry}"));
            if !ARGON2_PATH_ROOTS.iter().any(|root| path.starts_with(root)) {
                continue;
            }
            argon2_entries += 1;
            let allow_invalid = match entry.get("allow-invalid") {
                None => false,
                Some(toml::Value::Boolean(value)) => *value,
                Some(other) => panic!("`allow-invalid` of `{path}` is not a boolean: {other}"),
            };
            if argon2_is_normal && allow_invalid {
                violations.push(format!(
                    "`{path}` has allow-invalid while argon2 is a normal dependency"
                ));
            }
        }
    }
    assert!(
        argon2_entries > 0,
        "no argon2/password_hash entry in clippy.toml: the check would pass vacuously"
    );
    violations
}

#[test]
fn argon2_entries_have_no_allow_invalid_while_argon2_is_a_normal_dependency() {
    let cargo_toml = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    let clippy_toml = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let manifest: toml::Table = cargo_toml.parse().unwrap();
    let argon2 = &manifest["dependencies"]["argon2"];
    assert!(
        argon2.get("optional").is_none(),
        "argon2 must be a normal dependency (ADR 0002 section 2.1): {argon2}"
    );
    assert!(
        argon2.get("features").is_none(),
        "argon2 takes the workspace's `zeroize`-only features, nothing more: {argon2}"
    );
    assert_eq!(
        allow_invalid_violations(&cargo_toml, &clippy_toml),
        Vec::<String>::new()
    );
}

#[test]
fn the_one_shot_and_phc_features_are_enabled_only_by_the_negative_controls() {
    let cargo_toml = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    let manifest: toml::Table = cargo_toml.parse().unwrap();
    let features = manifest["features"].as_table().unwrap();
    for (name, enabled) in features {
        let enabled: Vec<&str> = enabled
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        let names_argon2 = enabled.iter().any(|item| item.starts_with("argon2"));
        if name == "lint-negative-controls" {
            assert_eq!(enabled, ["argon2/alloc", "argon2/simple"]);
        } else {
            assert!(
                !names_argon2,
                "feature `{name}` touches argon2: {enabled:?}"
            );
        }
    }
}

const PLANTED_CLIPPY_TOML: &str = r#"
disallowed-methods = [
  { path = "std::time::SystemTime::now", reason = "r" },
  { path = "argon2::Argon2::hash_password_into", reason = "r", allow-invalid = true },
]
disallowed-types = [
  { path = "argon2::Params", reason = "r" },
]
"#;

#[test]
fn planted_allow_invalid_with_a_normal_argon2_dependency_is_reported() {
    let normal = "[dependencies]\nargon2 = { workspace = true }\n";
    let as_string = "[dependencies]\nargon2 = \"0.5.3\"\n";
    for cargo_toml in [normal, as_string] {
        assert_eq!(
            allow_invalid_violations(cargo_toml, PLANTED_CLIPPY_TOML),
            vec![
                "`argon2::Argon2::hash_password_into` has allow-invalid while argon2 is a normal dependency"
                    .to_owned()
            ]
        );
    }
}

#[test]
fn allow_invalid_is_accepted_while_argon2_is_optional_or_absent() {
    let optional = "[dependencies]\nargon2 = { workspace = true, optional = true }\n";
    let absent = "[dependencies]\nzeroize = \"1\"\n";
    for cargo_toml in [optional, absent] {
        assert_eq!(
            allow_invalid_violations(cargo_toml, PLANTED_CLIPPY_TOML),
            Vec::<String>::new()
        );
    }
}

#[test]
#[should_panic(expected = "no argon2/password_hash entry")]
fn a_clippy_toml_without_argon2_entries_fails_loudly() {
    let clippy_toml = "disallowed-methods = []\ndisallowed-types = []\n";
    allow_invalid_violations("[dependencies]\nargon2 = \"0.5.3\"\n", clippy_toml);
}

#[test]
#[should_panic(expected = "is not a boolean")]
fn a_non_boolean_allow_invalid_fails_loudly() {
    let clippy_toml = "disallowed-methods = [{ path = \"argon2::X\", allow-invalid = \"yes\" }]\n\
                       disallowed-types = []\n";
    allow_invalid_violations("[dependencies]\nargon2 = \"0.5.3\"\n", clippy_toml);
}
