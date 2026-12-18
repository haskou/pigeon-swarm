// SPDX-License-Identifier: AGPL-3.0-only
//! The libp2p key entries of `clippy.toml` fire for every spelling (ADR 0031 section 5.5
//! requirement 4).
//!
//! A lint rule that names something unreachable silently forbids nothing, so this test runs
//! clippy itself, as `crates/crypto/tests/clippy_disallowed.rs` does:
//!
//! - negative control: `tests/clippy_controls/forbidden_node_key_calls.rs` reaches each entry
//!   in three spellings and clippy must report one error for each;
//! - coverage: the `libp2p_identity` entries of `clippy.toml` and the entries the control uses
//!   are compared in both directions, so a ban without a control (or a control without a ban)
//!   fails.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{path::PathBuf, process::Command};

/// The name of the negative-control example.
const CONTROL: &str = "forbidden_node_key_calls";

/// Where its source is, from the crate directory.
const CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_node_key_calls.rs";

/// The `clippy.toml` entries the control uses, with how many errors clippy must report for
/// each: one per spelling (a call, the fully qualified path, a function value through an alias).
const ENTRIES: &[(&str, usize)] = &[
    ("libp2p_identity::Keypair::generate_ed25519", 3),
    ("libp2p_identity::Keypair::to_protobuf_encoding", 3),
    ("libp2p_identity::Keypair::try_into_ed25519", 3),
    ("libp2p_identity::Keypair::derive_secret", 3),
    ("libp2p_identity::ed25519::Keypair::to_bytes", 3),
    ("libp2p_identity::ed25519::Keypair::secret", 3),
];

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Runs `cargo clippy` on the control with the disallowed lints denied and every other warning
/// allowed, returning (success, stderr). `CLIPPY_CONF_DIR` is removed: set by the caller's shell
/// it would point clippy at another configuration file than the crate's own `clippy.toml`.
fn run_clippy_on_control() -> (bool, String) {
    let output = Command::new(env!("CARGO"))
        .env_remove("CLIPPY_CONF_DIR")
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(crate_directory().join("Cargo.toml"))
        .args(["--features", "lint-negative-controls", "--example", CONTROL])
        .args([
            "--",
            "-A",
            "warnings",
            "-D",
            "clippy::disallowed_methods",
            "-D",
            "clippy::disallowed_types",
        ])
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo clippy can be started");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The `path = "..."` values of `clippy.toml` that name `libp2p_identity`.
fn banned_key_paths() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let start = line.find("path = \"")? + "path = \"".len();
            let length = line[start..].find('"')?;
            Some(line[start..start + length].to_owned())
        })
        .filter(|path| path.starts_with("libp2p_identity::"))
        .collect()
}

#[test]
fn the_forbidden_libp2p_key_calls_are_refused_by_clippy() {
    let (success, stderr) = run_clippy_on_control();

    assert!(!success, "the negative control compiled clean:\n{stderr}");
    for (entry, spellings) in ENTRIES {
        let reported = format!("disallowed method `{entry}`");
        assert_eq!(
            stderr.matches(&reported).count(),
            *spellings,
            "{CONTROL} must report `{entry}` once per spelling:\n{stderr}"
        );
    }
    let total: usize = ENTRIES.iter().map(|(_, spellings)| spellings).sum();
    assert_eq!(
        stderr.matches("use of a disallowed method").count(),
        total,
        "one error per spelling, no other:\n{stderr}"
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn every_libp2p_key_ban_has_a_control_and_every_control_a_ban() {
    let banned = banned_key_paths();
    assert!(
        banned.len() >= ENTRIES.len(),
        "clippy.toml bans too few libp2p key calls: {banned:?}"
    );
    for path in &banned {
        assert!(
            ENTRIES.iter().any(|(entry, _)| entry == path),
            "the ban on `{path}` has no negative control"
        );
    }
    for (entry, _) in ENTRIES {
        assert!(
            banned.iter().any(|path| path == entry),
            "the control uses `{entry}`, which clippy.toml does not ban"
        );
    }
}

#[test]
fn the_control_is_registered_with_its_source_path() {
    let manifest = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("path = \"{CONTROL_SOURCE}\"")),
        "Cargo.toml must name the control source explicitly"
    );
    assert!(
        crate_directory().join(CONTROL_SOURCE).is_file(),
        "the control source is missing"
    );
}
