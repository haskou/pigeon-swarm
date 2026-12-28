// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: the node refuses `SSLKEYLOGFILE` before it builds
//! anything, disables core dumps first thing, and discards a previous status
//! file before it opens the store.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_platform::data_dir::private_tempdir;

use std::{
    fs,
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::Path,
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use common::{
    NodeProcess, WAIT,
    fixture::{Fixture, provision_if_fresh},
};
use pigeon_node::status::STATUS_FILE;

const TEMPORARY_STATUS_FILE: &str = "node-status.txt.tmp";
const DB_FILE: &str = "mailboxes.db";

/// What a node run that was expected to stop by itself left behind.
struct Stopped {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Runs the node and waits for it to exit on its own. A node that is still
/// running after [`WAIT`] is killed and the test fails, so a guard that stops
/// working shows up as a failure, not as a hung test run.
fn run_node(data_dir: &Path, key_log: Option<&str>) -> Stopped {
    let operator_key = crate::common::OperatorKeyDir::new();
    provision_if_fresh(data_dir, Fixture::A);
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
    command
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--operator-key-file")
        .arg(operator_key.file())
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match key_log {
        Some(value) => command.env("SSLKEYLOGFILE", value),
        None => command.env_remove("SSLKEYLOGFILE"),
    };
    let mut child = command.spawn().expect("cannot start pigeon-node");
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("cannot poll pigeon-node") {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().expect("cannot kill pigeon-node");
            child.wait().expect("cannot reap pigeon-node");
            panic!("pigeon-node kept running; it should have stopped at startup");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    Stopped {
        status,
        stdout,
        stderr,
    }
}

fn plant_previous_status(data_dir: &Path) {
    fs::write(data_dir.join(STATUS_FILE), "left by a crashed node").unwrap();
    fs::write(data_dir.join(TEMPORARY_STATUS_FILE), "half-written").unwrap();
}

#[test]
fn a_key_log_variable_stops_the_node_before_it_builds_anything() {
    let data_dir = private_tempdir().unwrap();
    plant_previous_status(data_dir.path());
    // A path of this test alone, so a key log that another run left behind
    // cannot decide the last assertion.
    let key_log = data_dir.path().join("keys.log");
    let key_log_value = key_log.to_str().unwrap();

    let output = run_node(data_dir.path(), Some(key_log_value));

    let stderr = &output.stderr;
    assert!(!output.status.success(), "the node must not start");
    assert!(stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
    log_forms::assert_no_leaks(
        stderr,
        &[Watched::text("the SSLKEYLOGFILE value", key_log_value)],
    );
    // Nothing ran: no listener reported, no store created, the previous
    // status untouched (the start-up path would have removed it).
    assert!(output.stdout.is_empty(), "no LISTEN line");
    assert!(!data_dir.path().join(DB_FILE).exists(), "no store opened");
    assert!(data_dir.path().join(STATUS_FILE).exists());
    assert!(!key_log.exists(), "no key log written");
}

#[test]
fn an_empty_key_log_variable_also_stops_the_node() {
    let data_dir = private_tempdir().unwrap();
    let output = run_node(data_dir.path(), Some(""));
    assert!(!output.status.success());
    let stderr = &output.stderr;
    assert!(stderr.contains("SSLKEYLOGFILE"), "{stderr}");
}

#[test]
fn without_the_key_log_variable_the_node_starts_and_listens() {
    // Negative control for the two tests above: same binary, same arguments,
    // only the variable removed.
    let data_dir = private_tempdir().unwrap();
    let node = NodeProcess::spawn(data_dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    node.listen_addr("/tcp/");
}

#[test]
fn the_previous_status_is_discarded_before_the_store_is_opened() {
    let data_dir = private_tempdir().unwrap();
    plant_previous_status(data_dir.path());
    // A directory where the database file goes: opening the store fails, so
    // the node stops right there. Whatever it removed, it removed before.
    fs::create_dir(data_dir.path().join(DB_FILE)).unwrap();

    let output = run_node(data_dir.path(), None);

    assert!(!output.status.success(), "the store must fail to open");
    assert!(output.stdout.is_empty(), "no LISTEN line");
    assert!(
        !data_dir.path().join(STATUS_FILE).exists(),
        "status discarded"
    );
    assert!(
        !data_dir.path().join(TEMPORARY_STATUS_FILE).exists(),
        "temporary status discarded"
    );
}

/// The `Max core file size` soft and hard values from `/proc/<pid>/limits`.
fn core_limits(pid: u32) -> (String, String) {
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap_or_else(|| panic!("no core limit in {limits}"));
    let mut values = line["Max core file size".len()..].split_whitespace();
    (
        values.next().unwrap().to_owned(),
        values.next().unwrap().to_owned(),
    )
}

#[test]
fn a_running_node_has_core_dumps_disabled() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: /proc checks need Linux; run this test through ./dev");
        return;
    }
    let data_dir = private_tempdir().unwrap();
    let node = NodeProcess::spawn(data_dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    node.listen_addr("/tcp/");
    let pid = node.pid();

    // RLIMIT_CORE: soft and hard limit 1, at which the kernel starts no dump
    // program; a hard limit that is already 0 stays 0. The node inherits this
    // test's limits, so the value means something only when ours differs.
    let test_limits = core_limits(std::process::id());
    let limit = if test_limits.1 == "0" { "0" } else { "1" };
    let expected = (limit.to_owned(), limit.to_owned());
    if test_limits == expected {
        eprintln!("note: RLIMIT_CORE is already {limit} here; limit control skipped");
    }
    assert_eq!(core_limits(pid), expected);

    // PR_SET_DUMPABLE = 0: the kernel reports the files under a non-dumpable
    // process's `/proc/<pid>` as owned by root and refuses other processes of
    // the same uid access to its environment. Control: this test process is
    // dumpable, so its own entries show its uid and its environment reads.
    let this_process = std::process::id();
    let this_uid = fs::metadata(format!("/proc/{this_process}/status"))
        .unwrap()
        .uid();
    if this_uid == 0 {
        eprintln!("note: running as root, the dumpable check cannot tell apart");
        return;
    }
    fs::read(format!("/proc/{this_process}/environ")).expect("control: own environ reads");
    let node_status_uid = fs::metadata(format!("/proc/{pid}/status")).unwrap().uid();
    assert_eq!(node_status_uid, 0, "the node process is not dumpable");
    let denied = fs::read(format!("/proc/{pid}/environ")).unwrap_err();
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
}
