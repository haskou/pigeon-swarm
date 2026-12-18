// SPDX-License-Identifier: AGPL-3.0-only
//! One process per data directory, for the commands too (ADR 0031 section 5.3
//! rule 1): a command that reads a key file or opens a node database takes the
//! exclusive lock of the data directory with a try that never waits, refuses
//! with a typed error while a node serves or another command runs, and holds
//! the lock for its whole run. `health` (the status file only) and
//! `operator-key create` (a file outside the data directory) take no lock and
//! run beside a serving node.
//!
//! The helper every locking command calls is
//! `pigeon_node::config::command_lock::lock_for_command`; no locking command
//! exists yet, so the tests call the helper itself.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    fs,
    time::{Duration, Instant},
};

use pigeon_node::config::command_lock::lock_for_command;
use pigeon_platform::data_dir::{DataDirError, set_permission_bits};

use crate::common::WAIT;
use crate::node_identity::fixture::{Place, bare, file_set, refuse, serve, served_once};

#[test]
fn a_locking_command_refuses_while_a_node_serves() {
    let place = Place::new();
    let _node = serve(place.node());
    let refused = lock_for_command(&place.data_dir);
    assert!(
        matches!(refused, Err(DataDirError::Locked { .. })),
        "{:?}",
        refused.map(|_| "locked")
    );
}

#[test]
fn a_node_start_refuses_while_a_command_holds_the_lock() {
    let place = Place::new();
    served_once(&place);
    let _command = lock_for_command(&place.data_dir).unwrap();
    let before = file_set(&place.data_dir);
    let refusal = refuse(place.node());
    assert!(refusal.reason().contains("in use"), "{}", refusal.stderr);
    assert_eq!(file_set(&place.data_dir), before);
}

#[test]
fn a_second_command_refuses_while_the_first_runs_and_takes_the_lock_after_it() {
    let place = Place::new();
    served_once(&place);
    let first = lock_for_command(&place.data_dir).unwrap();
    assert!(matches!(
        lock_for_command(&place.data_dir),
        Err(DataDirError::Locked { .. })
    ));
    drop(first);
    let _second = lock_for_command(&place.data_dir).unwrap();
}

#[test]
fn a_locking_command_creates_no_missing_data_directory() {
    let place = Place::empty();
    assert!(lock_for_command(&place.data_dir).is_err());
    assert!(!place.data_dir.exists());
}

#[test]
fn a_locking_command_refuses_a_data_directory_the_node_refuses() {
    let place = Place::new();
    served_once(&place);
    assert!(set_permission_bits(&place.data_dir, 0o750).unwrap());
    let refused = lock_for_command(&place.data_dir);
    assert!(
        matches!(refused, Err(DataDirError::OpenToOthers { .. })),
        "{:?}",
        refused.map(|_| "locked")
    );
}

#[test]
fn health_runs_beside_a_serving_node_without_the_lock() {
    let place = Place::new();
    let _node = serve(place.node());
    let deadline = Instant::now() + WAIT;
    loop {
        let output = bare(&place, "info").arg("health").output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() && stdout.starts_with("healthy") {
            break;
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("in use"), "health took the lock: {stderr}");
        assert!(Instant::now() < deadline, "never healthy: {stderr}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn operator_key_create_runs_beside_a_serving_node_without_the_lock() {
    let place = Place::new();
    let _node = serve(place.node());
    let new_key = place.key_dir.join("second-key");
    let output = bare(&place, "info")
        .arg("--operator-key-file")
        .arg(&new_key)
        .args(["operator-key", "create"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&new_key).unwrap().len(), 32);
}
