// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: every command that opens a profile refuses a path
//! without a profile before it reads standard input. Each run gets a standard
//! input that is a pipe, held open by the test and never written: a command
//! that read it first would wait for the end of it and never exit, so a run
//! that is still going after a time limit is killed and fails the test.
//!
//! The commands come from the command line definition (`pigeon-cli --help`),
//! not from a list kept here: a command that is in neither table below fails
//! the test, so a new command has to be classified.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::BTreeSet,
    io::Read as _,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

/// How long a refusal may take: it needs no more than the start of the process.
const WAIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(20);

const NODE_ADDRESS: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const NETWORK: &str = "7075626c6963";
const ACCOUNT: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const CARD: &str = "/nonexistent/missing-profile.card";

/// Every run that opens a profile: the command and the flags that follow
/// `--profile <path>` and make the line parse. `recover` opens a profile in
/// three of its four modes.
const OPENS_A_PROFILE: &[(&str, &[&str])] = &[
    (
        "send",
        &["--node", NODE_ADDRESS, "--network", NETWORK, "--to", CARD],
    ),
    (
        "resend",
        &["--node", NODE_ADDRESS, "--network", NETWORK, "--to", CARD],
    ),
    (
        "receive",
        &[
            "--node",
            NODE_ADDRESS,
            "--network",
            NETWORK,
            "--card-out",
            CARD,
        ],
    ),
    ("add-contact", &["--card", CARD]),
    (
        "add-contact",
        &[
            "--username",
            "alice#0123-4567-89AB-CDEF",
            "--node",
            NODE_ADDRESS,
        ],
    ),
    ("accept-invitation", &["--network", NETWORK, "-"]),
    ("end-network", &["--network", NETWORK]),
    ("use-network", &["--network", NETWORK]),
    ("answer-change", &["--change", "1", "--answer", "mine"]),
    ("unlock", &[]),
    ("change-password", &[]),
    ("verify", &["--card", CARD]),
    ("reconfirm", &["--card", CARD]),
    ("delete-history", &["--to", CARD]),
    ("history-retention", &["--off"]),
    ("devices", &[]),
    ("contact-devices", &["--account", ACCOUNT]),
    ("revoke-device", &["--node", NODE_ADDRESS, "--device", "2"]),
    (
        "publish-device-list",
        &["--node", NODE_ADDRESS, "--network", "70"],
    ),
    ("list-networks", &["--node", NODE_ADDRESS]),
    (
        "join-network",
        &[
            "--node",
            NODE_ADDRESS,
            "--network",
            "70",
            "--member-file",
            CARD,
        ],
    ),
    ("resend-first-publication", &[]),
    (
        "approve-link",
        &["--node", NODE_ADDRESS, "--network", NETWORK],
    ),
    ("recover", &["--node", NODE_ADDRESS, "--finish"]),
    ("recover", &["--node", NODE_ADDRESS, "--give-up"]),
    ("recover", &["--node", NODE_ADDRESS, "--resume"]),
];

/// The commands that open no profile, each with the reason.
const OPENS_NO_PROFILE: &[(&str, &str)] = &[
    ("create-identity", "makes a profile that must not exist"),
    ("link-device", "makes a profile that must not exist"),
    (
        "forget-key-store-attempts",
        "works on a path whose profile cannot be opened",
    ),
    ("node-id", "connects to a node and reads no profile"),
];

/// Waits for `child` to end. A refusal comes at once; a child still running
/// after [`WAIT`] is waiting on standard input, so it is killed and the test
/// fails, rather than hanging until the runner ends it.
fn wait_or_kill(child: &mut Child, command: &str) -> ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{command}: still running after {WAIT:?}, it waits on standard input");
        }
        std::thread::sleep(POLL);
    }
}

/// Runs `command` (the name and the flags that follow `--profile <path>`) on a
/// profile path that holds no profile, with a standard input that stays open
/// and is never written, and checks the refusal: exit code 1, the
/// missing-profile text naming the path, nothing on standard output and nothing
/// made in the directory.
fn assert_refused_before_stdin(command: &str, flags: &[&str]) {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("profile.db");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .arg(command)
        .arg("--profile")
        .arg(&profile)
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // Held until the command has ended: the write end stays open and unwritten.
    let held_stdin = child.stdin.take().unwrap();
    let status = wait_or_kill(&mut child, command);
    drop(held_stdin);
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();

    assert_eq!(status.code(), Some(1), "{command}: {stderr}");
    assert!(
        stderr.contains(&missing_profile_text(&profile)),
        "{command}: {stderr}"
    );
    assert!(stdout.is_empty(), "{command}: {stdout}");
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none(),
        "{command}: nothing was made"
    );
}

/// The refusal of a path without a profile, as `unlock` words it.
fn missing_profile_text(profile: &Path) -> String {
    format!(
        "no profile was found at {}; `create-identity` or `recover` makes one on this path",
        profile.display()
    )
}

/// The commands of the command line definition: the names under `Commands:` of
/// `pigeon-cli --help`, without `help`.
fn commands_of_the_definition() -> BTreeSet<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("NO_COLOR", "1")
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .expect("cannot start pigeon-cli");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    help.lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_command_of_the_definition_is_classified_by_what_it_does_with_a_profile() {
    let mut classified: BTreeSet<String> = OPENS_A_PROFILE
        .iter()
        .map(|(command, _)| (*command).to_owned())
        .collect();
    classified.extend(
        OPENS_NO_PROFILE
            .iter()
            .map(|(command, _)| (*command).to_owned()),
    );

    assert_eq!(commands_of_the_definition(), classified);
}

#[test]
fn every_command_that_opens_a_profile_refuses_a_missing_one_before_it_reads_standard_input() {
    for (command, flags) in OPENS_A_PROFILE {
        assert_refused_before_stdin(command, flags);
    }
}
