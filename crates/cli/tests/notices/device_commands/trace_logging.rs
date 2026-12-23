// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli create-identity` with every target at `trace`, through the real
//! binary and a real `pigeon-node`.
//!
//! The command writes its questions to standard error and runs the transport
//! while it still holds that stream. The log writes to the same stream from the
//! tasks of the transport (the dial, the noise handshake), so a command that
//! keeps standard error locked stops at the first of those events and never
//! ends. The tests of `publish-device-list` at `trace` (`kept.rs`) prove the
//! same for the commands that run inside `NoticeReporter::around`.

use std::{
    io::{BufRead, BufReader, Read, Write as _},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use pigeon_crypto::log_forms::{self, Watched};
use pigeon_test_support::login_keychain;

use crate::{
    kdf_slots::exclusive_memory_lock,
    notice_support::{PASSWORD, identity_node_with},
};

/// How long the command may run before the test kills it. It is below the 120
/// seconds after which nextest ends a test, so a hung command fails by assertion
/// (with its log) and not as a timeout; the run itself takes a few seconds.
const WAIT: Duration = Duration::from_secs(90);

/// The groups of the seed on standard output, numbered one to sixteen.
const SEED_GROUPS: usize = 16;

/// What a `create-identity` run printed on both streams.
struct CreatedRun {
    /// The exit code; `None` for a command that had to be killed.
    code: Option<i32>,
    /// The sixteen groups of the seed, as printed (group, dash and check letter).
    seed_groups: Vec<String>,
    stderr: String,
    timed_out: bool,
}

/// Reads the numbered grid of the seed from `stdout`: two words a line, the
/// number and the group, until sixteen groups.
fn read_seed_groups(stdout: &mut impl BufRead) -> Vec<String> {
    let mut words = Vec::new();
    while words.len() < SEED_GROUPS * 2 {
        let mut line = String::new();
        if stdout.read_line(&mut line).unwrap() == 0 {
            break;
        }
        words.extend(line.split_whitespace().map(str::to_owned));
    }
    words
        .chunks(2)
        .filter_map(|pair| pair.get(1).cloned())
        .collect()
}

/// The number of the group the command asks to be typed, read from standard
/// error up to the end of the question; everything read is kept in `seen`.
fn read_asked_group(stderr: &mut impl Read, seen: &mut Vec<u8>) -> usize {
    const END: &str = "press Enter: ";
    let mut byte = [0_u8; 1];
    while !String::from_utf8_lossy(seen).ends_with(END) {
        assert_eq!(
            stderr.read(&mut byte).unwrap(),
            1,
            "the question never came"
        );
        seen.push(byte[0]);
    }
    let text = String::from_utf8_lossy(seen).into_owned();
    let after = text.rsplit("Type group ").next().unwrap();
    after.split_whitespace().next().unwrap().parse().unwrap()
}

/// Kills `child` at `deadline` if it is still running; returns its exit code.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<i32> {
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// `create-identity` on `profile` against the node at `address`, typed as a
/// user types it (the password, then the group the command asks for), with
/// `RUST_LOG=log`.
fn create_identity(profile: &Path, address: &str, log: &str) -> CreatedRun {
    assert!(
        !login_keychain::is_the_key_store_of(std::env::consts::OS),
        "this program would make an item in the login keychain: end the test before"
    );
    let _slot = exclusive_memory_lock();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("RUST_LOG", log)
        .env("NO_COLOR", "1")
        .args(["create-identity", "--profile"])
        .arg(profile)
        .args(["--node", address, "--network", "7075626c6963"])
        .args(["--allow-non-terminal-seed-output", "--password-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    let deadline = Instant::now() + WAIT;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = child.stderr.take().unwrap();

    let seed_groups = read_seed_groups(&mut stdout);
    let mut seen = Vec::new();
    let asked = read_asked_group(&mut stderr, &mut seen);
    stdin
        .write_all(format!("{}\n", seed_groups[asked - 1]).as_bytes())
        .unwrap();
    drop(stdin);
    // The rest of both streams is read on threads while the command runs, so a
    // full pipe never stops it.
    let (sender, receiver) = mpsc::channel();
    let rest = thread::spawn(move || {
        let mut text = Vec::new();
        stderr.read_to_end(&mut text).unwrap();
        let _ = sender.send(());
        text
    });
    thread::spawn(move || {
        let _ = stdout.read_to_end(&mut Vec::new());
    });
    let code = wait_until(&mut child, deadline);
    let _ = receiver.recv_timeout(Duration::from_secs(10));
    seen.extend(rest.join().unwrap());
    CreatedRun {
        code,
        seed_groups,
        stderr: String::from_utf8_lossy(&seen).into_owned(),
        timed_out: code.is_none(),
    }
}

/// `create-identity` with every target at trace ends with exit 0 and a profile,
/// the libp2p transport being in the log, and neither the password nor the seed
/// is in it. Kills: a standard-error lock held across the runtime (the run
/// reaches [`WAIT`] and is killed), a log without the transport (the secret
/// check would read a log that proves nothing), a password or seed in the log.
#[test]
fn create_identity_with_every_target_at_trace_ends_and_prints_no_password_or_seed() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let (node, address) = identity_node_with(&[]);
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");

    let run = create_identity(&profile, &address, "trace");

    assert!(
        !run.timed_out,
        "the command was still running after {WAIT:?}\nstderr: {}",
        run.stderr
    );
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    assert_eq!(run.seed_groups.len(), SEED_GROUPS, "{:?}", run.seed_groups);
    assert!(
        run.stderr.contains("libp2p_tcp"),
        "the log holds the transport, so the check is not vacuous: {}",
        run.stderr
    );
    assert!(profile.exists(), "the profile was made");
    let seed: String = run.seed_groups.iter().map(|group| &group[..4]).collect();
    let checked: String = run
        .seed_groups
        .iter()
        .map(|group| group.replace('-', ""))
        .collect();
    log_forms::assert_no_leaks(
        &run.stderr,
        &[
            Watched::text("the password", PASSWORD),
            Watched::text("the seed", &seed),
            Watched::text("the seed with its letters", &checked),
        ],
    );
    drop(node);
}
