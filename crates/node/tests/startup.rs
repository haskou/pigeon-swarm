// SPDX-License-Identifier: AGPL-3.0-only
//! The node binary refuses configurations that could never serve a read.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

/// Runs the node with `args` and returns what it printed on stderr after it
/// refused to start.
fn refused_start_stderr(args: &[&str]) -> String {
    let data_dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(args)
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-node");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "the node must not start: {stderr}"
    );
    stderr
}

// A time to live that overflows the clock is now stopped by the 300 s cap
// before the book is built; the book's own overflow check has a unit test in
// `challenge.rs`.
#[test]
fn a_challenge_time_to_live_above_the_cap_stops_the_node_at_startup() {
    let stderr = refused_start_stderr(&["--challenge-ttl-secs", "18446744073709551615"]);
    assert!(
        stderr.contains("--challenge-ttl-secs must not exceed 300"),
        "{stderr}"
    );
}

#[test]
fn a_total_challenge_limit_above_the_cap_stops_the_node_at_startup() {
    let stderr = refused_start_stderr(&["--max-challenges", "262145"]);
    assert!(
        stderr.contains("--max-challenges must not exceed 262144"),
        "{stderr}"
    );
}

#[test]
fn a_per_peer_challenge_limit_above_the_total_stops_the_node_at_startup() {
    let data_dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(["--max-challenges", "4", "--max-challenges-per-peer", "5"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-node");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("must not exceed --max-challenges"),
        "{stderr}"
    );
}

// The directory stores open at start-up (PS-353): a setting or a file that
// cannot work stops the node before it listens.

#[test]
fn an_admission_switch_without_a_quota_stops_the_node_at_startup() {
    let stderr =
        refused_start_stderr(&["--allow-new-identities", "--served-network", "7075626c6963"]);
    assert!(stderr.contains("--max-identities"), "{stderr}");
}

#[test]
fn a_quota_without_the_admission_switch_stops_the_node_at_startup() {
    let stderr = refused_start_stderr(&["--max-identities", "5"]);
    assert!(stderr.contains("--allow-new-identities"), "{stderr}");
}

#[test]
fn a_directory_database_that_cannot_be_opened_stops_the_node_at_startup() {
    let data_dir = tempfile::tempdir().unwrap();
    // A directory where the database file belongs.
    std::fs::create_dir(data_dir.path().join("directory.db")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-node");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot open the directory records"),
        "{stderr}"
    );
}
