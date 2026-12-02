// SPDX-License-Identifier: AGPL-3.0-only
//! The `cargo clippy` run that the negative-control test files of the crate share: the
//! crate directory, the `cargo` command and one run of the disallowed lints.

use std::{path::PathBuf, process::Command};

/// The directory of this package.
pub fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a
/// nextest setup script or the caller's shell it would point clippy at another
/// configuration file, and the controls would judge that file instead of the
/// crate's own `clippy.toml`.
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

/// Runs `cargo clippy` for this package with `extra` arguments and the
/// disallowed lints denied (every other warning allowed), returning (success,
/// stderr).
pub fn run_clippy(extra: &[&str]) -> (bool, String) {
    let output = cargo_command()
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(crate_directory().join("Cargo.toml"))
        .args(extra)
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
