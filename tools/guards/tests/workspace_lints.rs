// SPDX-License-Identifier: AGPL-3.0-only
//! The readability lints of the root `Cargo.toml` (PS-111) fire where they
//! must and stay quiet in test code. A lint that is configured but never
//! fires forbids nothing, so this test runs `cargo clippy` on a probe crate
//! that uses the real `[workspace.lints]` tables and the real root
//! `clippy.toml`:
//! - negative controls: `unwrap`, `expect` and an undocumented public item
//!   outside tests are each reported once;
//! - positive control: `unwrap` and `expect` inside `#[cfg(test)]` are not.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a nextest
/// setup script or the caller's shell it would point clippy at another configuration
/// file, and the probe would be judged by that file instead of the copy of the root
/// `clippy.toml` it carries (PS-789, ADR 0004 section 8).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

#[test]
fn every_cargo_command_of_the_probe_drops_clippy_conf_dir() {
    let dropped = cargo_command()
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "CLIPPY_CONF_DIR must be removed from the child environment"
    );
}

/// The `[workspace.lints.*]` tables of the root manifest, verbatim, with the
/// three lints this test is about checked to be present first.
fn workspace_lint_tables() -> String {
    let manifest = fs::read_to_string(repository_root().join("Cargo.toml")).expect("root manifest");
    let start = manifest
        .find("[workspace.lints.rust]")
        .expect("root manifest has [workspace.lints.rust]");
    let tables = manifest[start..].to_owned();
    for expected in [
        "missing_docs = \"deny\"",
        "unwrap_used = \"deny\"",
        "expect_used = \"deny\"",
    ] {
        assert!(tables.contains(expected), "root lints lack `{expected}`");
    }
    tables
}

const PROBE: &str = r#"//! Probe crate.

/// Documented, but panics on the production path.
pub fn production_unwrap() -> u8 {
    Some(1_u8).unwrap()
}

/// Documented, but panics on the production path.
pub fn production_expect() -> u8 {
    Some(1_u8).expect("always some")
}

pub fn undocumented() {}

#[cfg(test)]
mod tests {
    #[test]
    fn unwrap_and_expect_are_allowed_in_tests() {
        assert_eq!(Some(1_u8).unwrap(), 1);
        assert_eq!(Some(1_u8).expect("some"), 1);
    }
}
"#;

#[test]
fn the_workspace_lints_fire_outside_tests_and_not_inside() {
    let probe = std::env::temp_dir().join(format!("td-ps111-lint-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir_all(probe.join("src")).expect("create probe");
    fs::write(
        probe.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n\n[workspace]\n\n{}",
            workspace_lint_tables()
        ),
    )
    .expect("write manifest");
    fs::copy(
        repository_root().join("clippy.toml"),
        probe.join("clippy.toml"),
    )
    .expect("copy root clippy.toml");
    fs::write(probe.join("src/lib.rs"), PROBE).expect("write probe source");

    let output = cargo_command()
        .args(["clippy", "--all-targets", "--offline", "--manifest-path"])
        .arg(probe.join("Cargo.toml"))
        // Pedantic noise (`must_use_candidate`, ...) is not what is tested.
        .args(["--", "-A", "clippy::pedantic"])
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", probe.join("target"))
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_dir_all(&probe);

    assert!(
        !output.status.success(),
        "the probe compiled clean:\n{stderr}"
    );
    assert_eq!(
        stderr.matches("error: used `unwrap()`").count(),
        1,
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("error: used `expect()`").count(),
        1,
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("error: missing documentation").count(),
        1,
        "{stderr}"
    );
}
