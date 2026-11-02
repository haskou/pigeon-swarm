// SPDX-License-Identifier: AGPL-3.0-only
//! The two lints that make the `unsafe` of the Win32 leaf reviewable (ADR 0004 section 11,
//! PS-879) fire on its Windows half. That half sits under `cfg(windows)`, so a host run of
//! `cargo clippy` never compiles it and a lint that is configured but never fires there
//! forbids nothing. This test runs `cargo clippy` for `x86_64-pc-windows-msvc` on a probe
//! crate that carries the real lints tables of `crates/win32/Cargo.toml` and a
//! `cfg(windows)` module that opts in to `unsafe_code` the way the leaf does:
//!
//! - negative controls: an `unsafe` block without a `// SAFETY:` comment and a block that
//!   holds two unsafe operations are each reported once;
//! - positive control: a documented block with one operation is not;
//! - gap control: the same planted probe is clean for the host target, which is why the
//!   release gate needs the Windows-target run of the leaf itself.
//!
//! It needs the Windows target of the toolchain image and fails without it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const WINDOWS_TARGET: &str = "x86_64-pc-windows-msvc";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `cargo` this file starts. The variable that points clippy at a configuration
/// directory is removed: from a setup script or the caller's shell it would make the probe be
/// judged by another configuration file (PS-789, ADR 0004 section 8).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

#[test]
fn every_cargo_command_of_the_probe_drops_the_clippy_configuration_directory() {
    let dropped = cargo_command()
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "the variable must be removed from the child environment"
    );
}

/// The `[lints.*]` tables of the leaf manifest, verbatim: from `[lints.rust]` up to the first
/// table that is not a lints table.
fn leaf_lint_tables() -> String {
    let manifest = fs::read_to_string(repository_root().join("crates/win32/Cargo.toml"))
        .expect("leaf manifest");
    let start = manifest
        .find("[lints.rust]")
        .expect("the leaf manifest has [lints.rust]");
    let mut tables = String::new();
    for line in manifest[start..].lines() {
        if line.starts_with('[') && !line.starts_with("[lints.") {
            break;
        }
        tables.push_str(line);
        tables.push('\n');
    }
    for expected in [
        "unsafe_code = \"deny\"",
        "undocumented_unsafe_blocks = \"deny\"",
        "multiple_unsafe_ops_per_block = \"deny\"",
    ] {
        assert!(
            tables.contains(expected),
            "the leaf lints lack `{expected}`"
        );
    }
    tables
}

const DOCUMENTED: &str = r"    /// One operation, with its reason.
    pub fn documented() -> u8 {
        let value = 1_u8;
        let pointer = &raw const value;
        // SAFETY: `pointer` points at the live local `value`.
        unsafe { *pointer }
    }
";

const PLANTED: &str = r"    /// No comment on the block.
    pub fn undocumented() -> u8 {
        let value = 1_u8;
        let pointer = &raw const value;
        unsafe { *pointer }
    }

    /// Two unsafe operations in one block.
    pub fn two_operations() -> u8 {
        let (first_value, second_value) = (1_u8, 2_u8);
        let (first, second) = (&raw const first_value, &raw const second_value);
        // SAFETY: both pointers point at live locals.
        unsafe { *first + *second }
    }
";

/// The probe crate: a `cfg(windows)` module that opts in like the leaf's `mod sys`.
fn probe_source(functions: &str) -> String {
    format!(
        "//! Probe.\n/// The Windows half.\n#[cfg(windows)]\n#[allow(unsafe_code, reason = \"the leaf opts in the same way\")]\npub mod sys {{\n{functions}}}\n"
    )
}

/// `cargo clippy` of a probe with `source`; `target` is passed when given. Returns
/// (success, stderr).
fn clippy_probe(label: &str, source: &str, target: Option<&str>) -> (bool, String) {
    let probe = std::env::temp_dir().join(format!(
        "pigeon-guards-leaf-lints-{}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir_all(probe.join("src")).expect("create probe");
    fs::write(
        probe.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n{}\n[workspace]\n",
            leaf_lint_tables()
        ),
    )
    .expect("write manifest");
    fs::write(probe.join("src/lib.rs"), source).expect("write source");
    let mut command = cargo_command();
    command
        .args(["clippy", "--all-targets", "--offline", "--manifest-path"])
        .arg(probe.join("Cargo.toml"));
    if let Some(target) = target {
        command.args(["--target", target]);
    }
    // Pedantic noise is not what is tested.
    let output = command
        .args(["--", "-A", "clippy::pedantic"])
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", probe.join("target"))
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_dir_all(&probe);
    (output.status.success(), stderr)
}

#[test]
fn the_two_unsafe_lints_fire_once_each_on_the_windows_half_and_not_on_a_documented_block() {
    let (success, stderr) = clippy_probe(
        "planted",
        &probe_source(&format!("{DOCUMENTED}\n{PLANTED}")),
        Some(WINDOWS_TARGET),
    );
    assert!(!success, "the planted probe compiled clean:\n{stderr}");
    assert_eq!(
        stderr
            .matches("unsafe block missing a safety comment")
            .count(),
        1,
        "{stderr}"
    );
    assert_eq!(
        stderr
            .matches("unsafe operations, expected only one")
            .count(),
        1,
        "{stderr}"
    );
}

#[test]
fn a_documented_block_with_one_operation_is_clean_on_the_windows_target() {
    let (success, stderr) = clippy_probe("clean", &probe_source(DOCUMENTED), Some(WINDOWS_TARGET));
    assert!(success, "the documented probe was refused:\n{stderr}");
}

#[test]
fn the_planted_probe_is_clean_for_the_host_target_so_the_windows_run_is_needed() {
    let (success, stderr) = clippy_probe(
        "host",
        &probe_source(&format!("{DOCUMENTED}\n{PLANTED}")),
        None,
    );
    assert!(
        success,
        "a host run reached the Windows half; update ADR 0004 section 11:\n{stderr}"
    );
}
