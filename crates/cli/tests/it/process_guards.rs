// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: `harden_process` and the
//! `SSLKEYLOGFILE` guard run first thing in `main`, before the command line is
//! parsed and before anything reads standard input. Also: a path without a
//! profile fails without echoing what was piped in.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::kdf_slots::exclusive_memory_lock;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_test_support::files;

use std::{
    fs,
    io::Write as _,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(30);
/// A value that must never appear in the output.
const KEY_LOG_PATH: &str = "/tmp/pigeon-cli-process-guards-keys.log";
const PASSWORD: &str = "a password that opens the made profile";
const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"));
    command.env_remove("SSLKEYLOGFILE").env("NO_COLOR", "1");
    command
}

/// Makes `path` readable by its owner only, as a password file must be.
fn restrict_to_owner(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    files::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// A `devices` that blocks on standard input, which the test keeps open: the
/// profile is a made one (a real profile, at the production Argon2id cost), so
/// the command passes its check of the profile and waits for the password line
/// that never comes. A path without a profile would end at once, so it would
/// not do. The directory of the profile goes back with the child and must stay
/// alive as long as the child does.
fn blocked_on_stdin() -> (Child, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    {
        let _lock = exclusive_memory_lock();
        drop(
            pigeon_sdk::Profile::open_or_create_in(
                &profile,
                PASSWORD.as_bytes(),
                pigeon_crypto::mothers::provisioning_a(),
                &pigeon_sdk::new_device_draft::ProfileEnvironment::for_open().without_key_store(),
            )
            .unwrap(),
        );
    }
    let mut command = cli();
    command
        .args(["devices", "--profile"])
        .arg(&profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    (command.spawn().expect("cannot start pigeon-cli"), directory)
}

/// The `Max core file size` soft and hard values from `/proc/<pid>/limits`.
fn core_limits(pid: u32) -> Option<(String, String)> {
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).ok()?;
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))?;
    let mut values = line["Max core file size".len()..].split_whitespace();
    Some((values.next()?.to_owned(), values.next()?.to_owned()))
}

#[test]
fn the_key_log_guard_runs_before_the_command_line_is_parsed() {
    // The arguments are invalid on purpose: a parser that ran first would
    // answer with its usage text instead of the refusal.
    let output = cli()
        .env("SSLKEYLOGFILE", KEY_LOG_PATH)
        .arg("no-such-command")
        .output()
        .expect("cannot start pigeon-cli");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("SSLKEYLOGFILE"), "{stderr}");
    assert!(stderr.contains("refusing to start"), "{stderr}");
    assert!(
        !stderr.contains("Usage"),
        "the parser must not have run: {stderr}"
    );
    log_forms::assert_no_leaks(
        &stderr,
        &[Watched::text("the SSLKEYLOGFILE value", KEY_LOG_PATH)],
    );
}

#[test]
fn without_the_key_log_variable_the_same_invalid_command_reaches_the_parser() {
    // Negative control for the test above: without the variable the same
    // invalid command reaches the parser and prints its usage.
    let output = cli()
        .arg("no-such-command")
        .output()
        .expect("cannot start pigeon-cli");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("Usage"), "{stderr}");
}

#[test]
fn a_running_cli_has_core_dumps_disabled() {
    if std::env::consts::OS != "linux" {
        eprintln!("note: /proc checks need Linux; run this test through ./dev");
        return;
    }
    // Soft and hard limit 1, at which the kernel starts no dump program. A hard
    // limit that is already 0 cannot be raised and stays 0.
    let own = core_limits(std::process::id()).expect("the limits of this test");
    let limit = if own.1 == "0" { "0" } else { "1" };
    let expected = Some((limit.to_owned(), limit.to_owned()));
    let (mut child, _profile_directory) = blocked_on_stdin();
    let pid = child.id();
    let deadline = Instant::now() + WAIT;
    let limits = loop {
        let limits = core_limits(pid);
        if limits == expected || Instant::now() >= deadline {
            break limits;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    child.kill().expect("cannot kill pigeon-cli");
    child.wait().expect("cannot reap pigeon-cli");

    // The CLI inherits this test's limits, so the value means something only
    // when ours differs from it.
    if own == (limit.to_owned(), limit.to_owned()) {
        eprintln!("note: RLIMIT_CORE is already {limit} here; limit control skipped");
    }
    assert_eq!(limits, expected);
}

#[test]
fn a_path_without_a_profile_stops_the_command_without_echoing_stdin_or_creating_one() {
    let directory = tempfile::tempdir().unwrap();
    let mut child = cli()
        .args(["send", "--profile"])
        .arg(directory.path().join("profile.db"))
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .args(["--to", "/nonexistent/card"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // The refusal may come before the pipe is read: a closed pipe is fine.
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(b"a password\nNOT-A-SEED-MARKER\nthe message\n");

    let output = child.wait_with_output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("no profile was found"), "{stderr}");
    log_forms::assert_no_leaks(
        &stderr,
        &[
            Watched::text("the seed marker", "NOT-A-SEED-MARKER"),
            Watched::text("the message", "the message"),
            Watched::text("the password", "a password"),
        ],
    );
    assert!(
        !directory.path().join("profile.db").exists()
            && !directory.path().join("profile.db.rootkey").exists(),
        "send creates no profile"
    );
}

#[test]
fn a_password_file_and_an_empty_standard_input_reach_the_profile_without_any_seed_line() {
    let directory = tempfile::tempdir().unwrap();
    let password_file = directory.path().join("password");
    files::write(&password_file, b"a password\n").unwrap();
    restrict_to_owner(&password_file);
    let mut child = cli()
        .args(["send", "--profile", "/nonexistent/profile.db"])
        .arg("--password-file")
        .arg(&password_file)
        .args(["--node", NODE_ADDRESS, "--network", "7075626c6963"])
        .args(["--to", "/nonexistent/card"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    drop(child.stdin.take());

    let output = child.wait_with_output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("cannot open the profile"), "{stderr}");
    log_forms::assert_no_leaks(&stderr, &[Watched::text("the seed line", "seed line")]);
}
