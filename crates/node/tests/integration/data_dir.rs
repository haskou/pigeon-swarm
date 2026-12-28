// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory rules of spec section 4.1, with the real binary: the node
//! creates a missing data directory with mode `0700`, refuses to start on one
//! that its group or others can reach, and `pigeon-node health` applies the same
//! rule, so a status file planted in a refused directory never reads healthy.
//!
//! Modes are set and read through the `test-support` helpers of
//! `pigeon-platform`, so these tests carry no platform `cfg`. The rules
//! themselves (ancestors, owners, links, entries) are tested in
//! `pigeon-platform`, `data_dir::tests`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use common::{
    NodeProcess, WAIT,
    fixture::{Fixture, provision_if_fresh, seed_data_dir},
};
use pigeon_node::{
    config::MailboxAdmissionMode,
    status::{NodeStatus, STATUS_FILE, unix_now},
    status_file::write_status,
};
use pigeon_platform::{
    clock::SystemClock,
    data_dir::{private_tempdir, set_permission_bits},
    key_files::permission_bits,
};

const LISTEN: [&str; 2] = ["--listen", "/ip4/127.0.0.1/tcp/0"];

fn set_mode(path: &Path, mode: u32) {
    assert!(
        set_permission_bits(path, mode).unwrap(),
        "this platform keeps no permission bits"
    );
}

/// A node that is killed when the test ends, and the directory of its operator
/// key file.
struct RunningNode {
    child: Child,
    _operator_key: common::OperatorKeyDir,
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the node in `working_directory` with `--data-dir data_dir` as given
/// (a relative path stays relative) and waits for its first `LISTEN` line.
fn start_in(working_directory: &Path, data_dir: &str) -> RunningNode {
    let operator_key = common::OperatorKeyDir::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(LISTEN)
        .args(["--data-dir", data_dir])
        .arg("--operator-key-file")
        .arg(operator_key.file())
        .current_dir(working_directory)
        .env("NO_COLOR", "1")
        .env_remove("SSLKEYLOGFILE")
        .env_remove("PIGEON_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("cannot start pigeon-node");
    let stdout = child.stdout.take().unwrap();
    let node = RunningNode {
        child,
        _operator_key: operator_key,
    };
    let (first_line, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if first_line.send(line).is_err() {
                break;
            }
        }
    });
    let line = lines
        .recv_timeout(WAIT)
        .expect("the node printed no LISTEN line");
    assert!(line.starts_with("LISTEN "), "{line}");
    node
}

/// Runs the node on `data_dir` and returns what it left when it stopped by
/// itself. A node that is still running after [`WAIT`] is killed and the test
/// fails, so a refusal that is missing cannot hang the run.
fn run_to_exit(data_dir: &Path) -> Output {
    let operator_key = common::OperatorKeyDir::new();
    provision_if_fresh(data_dir, Fixture::A);
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(LISTEN)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--operator-key-file")
        .arg(operator_key.file())
        .env("NO_COLOR", "1")
        .env_remove("SSLKEYLOGFILE")
        .env_remove("PIGEON_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-node");
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the node did not refuse to start on {}", data_dir.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status,
        stdout: Vec::new(),
        stderr,
    }
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_health(data_dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .arg("--data-dir")
        .arg(data_dir)
        .arg("health")
        .env_remove("PIGEON_STATUS_INTERVAL_SECS")
        .env_remove("PIGEON_STATUS_MAX_AGE_SECS")
        .env_remove("PIGEON_DATA_DIR")
        .output()
        .expect("cannot run pigeon-node health")
}

fn publish_healthy_status(data_dir: &Path) {
    let status = NodeStatus {
        updated_unix_secs: unix_now(&SystemClock),
        listen_addresses: 2,
        store_writable: true,
        admission: MailboxAdmissionMode::Open,
        registered_mailboxes: 3,
        max_mailboxes: 250,
        authenticated_peers: 0,
        relay_bytes: 0,
        forwarded_bytes: 0,
        forwarding_refused: 0,
    };
    write_status(data_dir, &status).unwrap();
}

fn assert_refused_with_mode(output: &Output, data_dir: &Path, shown_mode: &str) {
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(output));
    let stderr = stderr_of(output);
    assert!(stderr.contains(&data_dir.display().to_string()), "{stderr}");
    assert!(stderr.contains(shown_mode), "{stderr}");
}

#[test]
fn the_node_creates_a_missing_data_dir_with_mode_0700() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("new");
    let _node = NodeProcess::spawn(&data_dir, &LISTEN);
    // The directory exists and is locked before the node makes its key and
    // grinds its proof, so the test does not wait for a listen address.
    let deadline = Instant::now() + WAIT;
    while !data_dir.join("node.lock").exists() {
        assert!(Instant::now() < deadline, "the node made no data directory");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(permission_bits(&data_dir).unwrap(), 0o700);
}

#[test]
fn the_node_refuses_a_group_writable_data_dir() {
    let tmp = tempfile::tempdir().unwrap();
    set_mode(tmp.path(), 0o720);
    let output = run_to_exit(tmp.path());
    assert_refused_with_mode(&output, tmp.path(), "0720");
}

#[test]
fn the_node_refuses_a_world_writable_data_dir() {
    let tmp = tempfile::tempdir().unwrap();
    set_mode(tmp.path(), 0o702);
    let output = run_to_exit(tmp.path());
    assert_refused_with_mode(&output, tmp.path(), "0702");
}

#[test]
fn the_node_starts_on_an_existing_0700_data_dir() {
    let tmp = private_tempdir().unwrap();
    let node = NodeProcess::spawn(tmp.path(), &LISTEN);
    node.listen_addr("/tcp/");
    assert_eq!(permission_bits(tmp.path()).unwrap(), 0o700);
}

#[test]
fn health_reports_a_refused_data_dir_unhealthy_even_with_a_fresh_status() {
    let tmp = tempfile::tempdir().unwrap();
    publish_healthy_status(tmp.path());
    set_mode(tmp.path(), 0o720);
    let output = run_health(tmp.path());
    assert_refused_with_mode(&output, tmp.path(), "0720");
    assert!(stderr_of(&output).contains("unhealthy"));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "",
        "an unhealthy node prints nothing on stdout"
    );
}

#[test]
fn a_refused_data_dir_keeps_its_status_file() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join(STATUS_FILE), "left by an earlier run").unwrap();
    set_mode(tmp.path(), 0o720);
    let output = run_to_exit(tmp.path());
    assert_refused_with_mode(&output, tmp.path(), "0720");
    assert!(
        tmp.path().join(STATUS_FILE).exists(),
        "the check runs before the stale status is removed"
    );
}

#[test]
fn the_node_starts_with_a_relative_data_dir() {
    let tmp = tempfile::tempdir().unwrap();
    seed_data_dir(&tmp.path().join("data"), Fixture::A);
    let _node = start_in(tmp.path(), "data");
    assert!(
        tmp.path().join("data").join("node.lock").exists(),
        "the node did not use the relative data directory"
    );
}

/// The data directory whose parent does not exist, so the refusal carries the
/// answer of the operating system as its cause.
fn directory_without_a_parent(tmp: &tempfile::TempDir) -> (std::path::PathBuf, String) {
    let data_dir = tmp.path().join("absent").join("node");
    let refusal = format!(
        "data directory {}: its parent does not exist or cannot be resolved; create the parent first: \
         No such file or directory (os error 2)",
        data_dir.display()
    );
    (data_dir, refusal)
}

#[test]
fn the_start_prints_the_cause_of_a_refused_data_dir_once() {
    let tmp = tempfile::tempdir().unwrap();
    let (data_dir, refusal) = directory_without_a_parent(&tmp);
    let output = run_to_exit(&data_dir);
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), format!("pigeon-node: {refusal}\n"));
}

#[test]
fn health_prints_the_cause_of_a_refused_data_dir_once() {
    let tmp = tempfile::tempdir().unwrap();
    let (data_dir, refusal) = directory_without_a_parent(&tmp);
    let output = run_health(&data_dir);
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    assert_eq!(
        stderr_of(&output),
        format!("pigeon-node health: unhealthy: {refusal}\n")
    );
}
