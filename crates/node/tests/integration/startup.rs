// SPDX-License-Identifier: AGPL-3.0-only
//! The node binary refuses configurations that could never serve a read.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    io::Read as _,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// How long a node that was told to refuse may take to exit before the test
/// calls it a node that started.
const REFUSAL_WAIT: Duration = Duration::from_secs(20);

/// Runs the node with `args` and returns what it printed on stderr after it
/// refused to start. A node that starts instead is killed after
/// [`REFUSAL_WAIT`] and fails the test, so a refusal that is missing cannot
/// hang the run.
fn refused_start_stderr(args: &[&str]) -> String {
    let data_dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(args)
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-node");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > REFUSAL_WAIT {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the node did not refuse to start with {args:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!status.success(), "the node must not start: {stderr}");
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
fn a_node_refuses_to_start_with_a_parked_total_below_the_incoming_total() {
    let stderr = refused_start_stderr(&[
        "--max-incoming-connections",
        "600",
        "--max-parked-request-buckets",
        "599",
    ]);
    assert!(
        stderr
            .contains("--max-parked-request-buckets must not be below --max-incoming-connections"),
        "{stderr}"
    );
}

#[test]
fn a_parked_total_above_the_ceiling_stops_the_node_at_startup() {
    let stderr = refused_start_stderr(&["--max-parked-request-buckets", "262145"]);
    assert!(
        stderr.contains("--max-parked-request-buckets must not exceed 262144"),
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

// The intro queues open at start-up (PS-515): a setting or a file that cannot
// work stops the node before it listens.

#[test]
fn an_intro_sweep_interval_out_of_range_stops_the_node_at_startup() {
    for interval in ["0", "59", "86401"] {
        let stderr = refused_start_stderr(&["--intro-expiry-sweep-secs", interval]);
        assert!(
            stderr.contains("--intro-expiry-sweep-secs must be between 60 and 86400"),
            "{interval}: {stderr}"
        );
    }
}

#[test]
fn an_intro_database_that_cannot_be_opened_stops_the_node_at_startup() {
    let data_dir = tempfile::tempdir().unwrap();
    // A directory where the database file belongs.
    std::fs::create_dir(data_dir.path().join("intro.db")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir.path())
        .env("NO_COLOR", "1")
        .output()
        .expect("cannot start pigeon-node");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot open the intro queues"), "{stderr}");
}

#[test]
fn a_linking_publish_rate_out_of_range_stops_the_node_at_startup() {
    // PS-616, SL-T610 B7: the publish rate of device linking is validated by
    // `Config::validate` before the node opens anything. The text is the
    // range refusal of the validation, not a parser message.
    for (flags, refusal) in [
        (
            ["--linking-publish-per-hour", "61"],
            "--linking-publish-per-hour must be 1 to 60",
        ),
        (
            ["--linking-publish-burst", "21"],
            "--linking-publish-burst must be 1 to 20",
        ),
        (
            ["--linking-publish-burst", "0"],
            "--linking-publish-burst must be 1 to 20",
        ),
        (
            ["--linking-publish-per-hour", "4"],
            "--linking-publish-burst must not exceed --linking-publish-per-hour",
        ),
    ] {
        let stderr = refused_start_stderr(&flags);
        assert!(stderr.contains(refusal), "{flags:?}: {stderr}");
    }
}

#[test]
fn an_unknown_linking_flag_stops_the_node_at_startup() {
    let stderr = refused_start_stderr(&["--linking-publish-per-day", "5"]);
    assert!(stderr.contains("unexpected argument"), "{stderr}");
    assert!(stderr.contains("--linking-publish-per-day"), "{stderr}");
}
