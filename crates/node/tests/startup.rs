// SPDX-License-Identifier: AGPL-3.0-only
//! The node binary refuses configurations that could never serve a read.

use std::process::Command;

#[test]
fn a_challenge_time_to_live_that_overflows_the_clock_stops_the_node_at_startup() {
    let data_dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(["--challenge-ttl-secs", "18446744073709551615"])
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-node");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the node must not start");
    assert!(stderr.contains("time to live"), "{stderr}");
    assert!(stderr.contains("overflows"), "{stderr}");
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
