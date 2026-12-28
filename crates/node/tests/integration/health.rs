// SPDX-License-Identifier: AGPL-3.0-only
//! With real processes: `pigeon-node health`
//! exits 0 only when the node is listening and its store is writable.
//!
//! The first group feeds the binary status files that a node could publish and
//! checks the exit code for each; the second runs a real node and follows its
//! health through start, a crash and a clean stop, and as a relay out of reach.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_platform::data_dir::private_tempdir;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

use common::{NodeProcess, WAIT};
use pigeon_node::{
    config::MailboxAdmissionMode,
    status::{NodeStatus, STATUS_FILE, unix_now},
    status_file::write_status,
};
use pigeon_platform::clock::SystemClock;

/// Runs `pigeon-node health` on `data_dir` with a clean `PIGEON_*` environment
/// and the default timing (refresh 5 s, age limit 15 s).
fn health(data_dir: &Path) -> Output {
    health_with_timing(data_dir, 5, 15)
}

fn health_with_timing(data_dir: &Path, interval_secs: u64, max_age_secs: u64) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--status-interval-secs")
        .arg(interval_secs.to_string())
        .arg("--status-max-age-secs")
        .arg(max_age_secs.to_string())
        .arg("health")
        .env_remove("PIGEON_STATUS_INTERVAL_SECS")
        .env_remove("PIGEON_STATUS_MAX_AGE_SECS")
        .env_remove("PIGEON_DATA_DIR")
        .output()
        .expect("cannot run pigeon-node health")
}

/// Timing given to the node under test, and to `health` when it follows it.
const NODE_INTERVAL_SECS: u64 = 1;
const NODE_MAX_AGE_SECS: u64 = 3;

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn publish(dir: &Path, listen_addresses: u32, store_writable: bool, age_secs: u64) {
    let status = NodeStatus {
        updated_unix_secs: unix_now(&SystemClock) - age_secs,
        listen_addresses,
        store_writable,
        admission: MailboxAdmissionMode::Open,
        registered_mailboxes: 3,
        max_mailboxes: 250,
        authenticated_peers: 0,
        relay_bytes: 0,
        forwarded_bytes: 0,
        forwarding_refused: 0,
    };
    write_status(dir, &status).unwrap();
}

#[test]
fn exits_0_for_a_fresh_status_that_is_listening_with_a_writable_store() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 2, true, 0);
    let output = health(dir.path());
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).trim(),
        "healthy admission=open mailboxes=3/250"
    );
}

#[test]
fn exits_1_when_the_node_is_not_listening() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 0, true, 0);
    let output = health(dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("not listening"),
        "{}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "");
}

#[test]
fn exits_1_when_the_store_is_not_writable() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 2, false, 0);
    let output = health(dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("store is not writable"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn exits_1_when_the_status_is_older_than_the_limit() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 2, true, 60);
    let output = health(dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("old"), "{}", stderr(&output));
}

#[test]
fn exits_1_without_a_status_file_and_with_a_malformed_one() {
    let dir = private_tempdir().unwrap();
    let missing = health(dir.path());
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("no status file"),
        "{}",
        stderr(&missing)
    );

    fs::write(dir.path().join(STATUS_FILE), "healthy\n").unwrap();
    let malformed = health(dir.path());
    assert_eq!(malformed.status.code(), Some(1));
    // The parse cause follows the level that names the file, so an operator
    // learns which part of the status is wrong.
    assert!(
        stderr(&malformed).contains("malformed: status header is missing or not `"),
        "{}",
        stderr(&malformed)
    );
}

#[test]
fn reads_the_data_directory_from_the_environment_like_the_image_does() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 1, true, 0);
    let run = |data_dir: &Path| {
        Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
            .arg("health")
            .env("PIGEON_DATA_DIR", data_dir)
            .output()
            .unwrap()
    };
    assert_eq!(run(dir.path()).status.code(), Some(0));
    let elsewhere = private_tempdir().unwrap();
    assert_eq!(run(elsewhere.path()).status.code(), Some(1));
}

#[test]
fn rejects_a_max_age_that_is_not_above_the_refresh_interval() {
    let dir = private_tempdir().unwrap();
    publish(dir.path(), 1, true, 0);
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args([
            "health",
            "--status-interval-secs",
            "5",
            "--status-max-age-secs",
            "5",
        ])
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("status-max-age"),
        "{}",
        stderr(&output)
    );
}

/// Polls `health` (with the node's short age limit) until it exits `expected`.
fn wait_for_health_exit(data_dir: &Path, expected: i32) -> Output {
    let deadline = Instant::now() + WAIT;
    loop {
        let output = health_with_timing(data_dir, NODE_INTERVAL_SECS, NODE_MAX_AGE_SECS);
        if output.status.code() == Some(expected) {
            return output;
        }
        assert!(
            Instant::now() < deadline,
            "health never exited {expected}; last stderr: {}",
            stderr(&output)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_running_node_is_healthy_and_stops_being_so_when_it_crashes_or_exits() {
    let data = private_tempdir().unwrap();
    let interval = NODE_INTERVAL_SECS.to_string();
    let max_age = NODE_MAX_AGE_SECS.to_string();
    let spawn = || {
        NodeProcess::spawn(
            data.path(),
            &[
                "--listen",
                "/ip4/127.0.0.1/tcp/0",
                "--status-interval-secs",
                &interval,
                "--status-max-age-secs",
                &max_age,
            ],
        )
    };

    // Before the node exists there is nothing to vouch for it.
    assert_eq!(health(data.path()).status.code(), Some(1));

    let mut node = spawn();
    node.listen_addr("/tcp/");
    wait_for_health_exit(data.path(), 0);

    // A crash leaves the file behind; it goes stale and health turns to 1.
    node.kill_abruptly();
    assert!(data.path().join(STATUS_FILE).exists());
    let stale = wait_for_health_exit(data.path(), 1);
    assert!(stderr(&stale).contains("old"), "{}", stderr(&stale));

    // The restarted node does not inherit the dead one's file...
    let mut node = spawn();
    node.listen_addr("/tcp/");
    wait_for_health_exit(data.path(), 0);

    // ...and a clean stop (SIGTERM, as `docker stop`) removes the status.
    assert!(node.stop_gracefully().success());
    assert!(!data.path().join(STATUS_FILE).exists());
    let stopped = health(data.path());
    assert_eq!(stopped.status.code(), Some(1));
    assert!(
        stderr(&stopped).contains("no status file"),
        "{}",
        stderr(&stopped)
    );
}

#[test]
fn a_running_node_reports_its_admission_and_mailbox_counts_in_health() {
    let interval = NODE_INTERVAL_SECS.to_string();
    let max_age = NODE_MAX_AGE_SECS.to_string();
    let timing = [
        "--status-interval-secs",
        &interval,
        "--status-max-age-secs",
        &max_age,
    ];
    let run = |extra: &[&str], expected: &str| {
        let data = private_tempdir().unwrap();
        let mut args = vec!["--listen", "/ip4/127.0.0.1/tcp/0"];
        args.extend_from_slice(&timing);
        args.extend_from_slice(extra);
        let mut node = NodeProcess::spawn(data.path(), &args);
        node.listen_addr("/tcp/");
        let output = wait_for_health_exit(data.path(), 0);
        assert_eq!(stdout(&output).trim(), expected);
        assert!(node.stop_gracefully().success());
    };
    run(&[], "healthy admission=closed mailboxes=0");
    run(
        &["--mailbox-admission", "open", "--max-mailboxes", "5"],
        "healthy admission=open mailboxes=0/5",
    );
}

#[test]
fn a_running_relay_that_nobody_can_reach_is_healthy_and_says_once_that_it_stays_off() {
    let data = private_tempdir().unwrap();
    let mut node = NodeProcess::spawn(
        data.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--relay-server",
            "true",
            "--redial-secs",
            "1",
            "--status-interval-secs",
            &NODE_INTERVAL_SECS.to_string(),
        ],
    );
    node.wait_log(&["WARN", "the relay stays off"]);
    wait_for_health_exit(data.path(), 0);

    // Two more turns of the loop that said it.
    std::thread::sleep(Duration::from_millis(2_500));
    let (_, log) = node.stop_and_collect_output();
    assert!(!log.contains("the relay stays off"), "{log}");
}
