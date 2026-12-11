// SPDX-License-Identifier: AGPL-3.0-only
//! The `cargo` every clippy probe test starts. `CLIPPY_CONF_DIR` is removed: set by a nextest
//! setup script or the caller's shell it would point clippy at another configuration file, and
//! the probe would be judged by that file instead of its own copy (ADR 0004 section 8).
//!
//! Included with `#[path = "support/clippy_cargo.rs"] mod clippy_cargo;`; each includer runs
//! the control below on its own.

use std::process::Command;

/// A `cargo` command with `CLIPPY_CONF_DIR` removed from the child environment.
pub fn cargo_command() -> Command {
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
