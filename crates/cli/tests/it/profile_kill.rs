// SPDX-License-Identifier: AGPL-3.0-only
//! The real `pigeon-cli create-identity` killed at two stops where it waits on
//! the test, so each kill lands at its stop whatever the scheduling (spec
//! section 3.15.7, ADR 0008 section 2.10): while it waits on standard input for
//! the seed answer, before anything of the profile is written, and while it
//! waits on a test listener named as its node, after its profile was made.
//! After the first kill nothing opens and a new creation at the path succeeds;
//! after the second the profile opens. The kills between the key file and the
//! rename of the staging database are the `pigeon-sdk` unit test
//! `profile::tests::creation_kill`, where a file-system port stops the creation
//! at each step; the binary has no such stop, and a product build gets none.
//! This is order proof, not lost-write proof: a kill stops the process, and
//! the kernel keeps every write it was given.
//!
//! The binary is a product build, so its Argon2id runs at the production cost:
//! hence the `argon2-heavy` group of `.config/nextest.toml` and the memory lock.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside a #[test] function unwrap like the tests"
)]

use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_test_support::login_keychain;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, ChildStderr, ChildStdin, Command, Stdio},
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::kdf_slots::exclusive_memory_lock;

const PASSWORD: &str = "the password of the killed creations";

/// The peer id of the node addresses below; nothing checks it before the dial.
const NODE_PEER: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The port of the node of a run that is not killed: port 1 of the loopback,
/// where nothing listens, so the run ends at its publication, after its
/// profile was made.
const NO_NODE_PORT: u16 = 1;

/// How long the test waits between two looks at its listener while the run
/// makes its profile. It bounds the wait only: the stop is the accepted
/// connection, which comes after the profile was made, so the interval never
/// decides where the kill lands.
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// A stop of a run, where it waits on the test and is killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillStop {
    /// It has shown its seed and asks for a group of it: nothing of the
    /// profile is written yet.
    SeedQuestion,
    /// It has made its profile and connected to its node, the test listener,
    /// which never answers.
    NodeConnection,
}

/// The stops of the test, in order.
const KILL_STOPS: [KillStop; 2] = [KillStop::SeedQuestion, KillStop::NodeConnection];

impl KillStop {
    /// The files a kill at this stop leaves.
    const fn files_left(self) -> FilesLeft {
        match self {
            Self::SeedQuestion => FilesLeft {
                key_file: false,
                staging_database: false,
                database: false,
            },
            Self::NodeConnection => FilesLeft {
                key_file: true,
                staging_database: false,
                database: true,
            },
        }
    }
}

/// The end of the question for the seed group, which has no line end after it.
const QUESTION_END: &str = "press Enter: ";

/// What comes before the number of the group the question asks for.
const QUESTION_START: &str = "Type group ";

/// The lines of the seed grid on standard output.
const GRID_LINES: usize = 4;

/// The characters of a seed group, before its dash and check letter.
const GROUP_LEN: usize = 4;

fn sibling(profile: &Path, suffix: &str) -> PathBuf {
    let mut name = profile.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Which of the three files of a creation are at the path.
#[derive(Debug, PartialEq, Eq)]
struct FilesLeft {
    key_file: bool,
    staging_database: bool,
    database: bool,
}

impl FilesLeft {
    fn of(profile: &Path) -> Self {
        Self {
            key_file: sibling(profile, ".rootkey").exists(),
            staging_database: sibling(profile, ".creating").exists(),
            database: profile.exists(),
        }
    }
}

/// A `create-identity` run on `profile`; killed and reaped on drop, so a
/// failing test leaves no process behind.
struct CreateIdentity {
    child: Child,
    input: ChildStdin,
    answer: String,
    standard_error: Option<ChildStderr>,
    drain: Option<JoinHandle<String>>,
}

impl CreateIdentity {
    /// Starts the run with `node_port` as the port of its node, gives it the
    /// password, and reads the seed grid and the question: the run then waits
    /// on its standard input for the answer. `Err` holds the standard error of
    /// a run that ended without showing a seed (a refused creation).
    fn start_to_the_question(profile: &Path, node_port: u16) -> Result<Self, String> {
        assert!(
            !login_keychain::is_the_key_store_of(std::env::consts::OS),
            "this program would make an item in the login keychain: end the test before"
        );
        let node = format!("/ip4/127.0.0.1/tcp/{node_port}/p2p/{NODE_PEER}");
        let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
            .env_remove("SSLKEYLOGFILE")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("NO_COLOR", "1")
            .args(["create-identity", "--profile"])
            .arg(profile)
            .args(["--node", &node, "--network", "7075626c6963"])
            .args(["--allow-non-terminal-seed-output", "--password-only"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(format!("{PASSWORD}\n").as_bytes()).unwrap();
        let mut standard_error = child.stderr.take().unwrap();
        let Some(groups) = seed_groups(BufReader::new(child.stdout.take().unwrap())) else {
            let mut text = String::new();
            standard_error.read_to_string(&mut text).unwrap();
            let _ = child.wait();
            return Err(text);
        };
        let asked = asked_group(&mut standard_error);
        Ok(Self {
            child,
            input,
            answer: groups[asked - 1].clone(),
            standard_error: Some(standard_error),
            drain: None,
        })
    }

    /// Answers the question: from here on the run makes the profile. The rest
    /// of standard error is read on, so the run never blocks on a full pipe;
    /// standard input stays open and is never written again.
    fn answer(&mut self) {
        self.input
            .write_all(format!("{}\n", self.answer).as_bytes())
            .unwrap();
        let mut standard_error = self.standard_error.take().unwrap();
        self.drain = Some(thread::spawn(move || {
            let mut rest = String::new();
            let _ = standard_error.read_to_string(&mut rest);
            rest
        }));
    }

    /// Waits until the answered run connects to `listener`, its node, and
    /// returns the connection, which the caller keeps open until the kill. The
    /// looks are bounded by the run: one that ends first fails with its
    /// standard error.
    fn wait_for_the_connection(&mut self, listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        loop {
            match listener.accept() {
                Ok((connection, _)) => return connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("the listener failed: {error}"),
            }
            let ended = self.child.try_wait().unwrap().is_some();
            assert!(
                !ended,
                "the run ended before it connected to its node: {}",
                self.wait_for_the_end()
            );
            thread::sleep(ACCEPT_POLL_INTERVAL);
        }
    }

    /// Kills the run, which must still be running at its stop.
    fn kill(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "the run ended before its kill"
        );
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }

    /// Waits for the answered run to end by itself and returns its standard
    /// error.
    fn wait_for_the_end(&mut self) -> String {
        let _ = self.child.wait().unwrap();
        self.drain.take().unwrap().join().unwrap()
    }
}

impl Drop for CreateIdentity {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The seed groups of the grid, each without its dash and check letter; `None`
/// when standard output ends first.
fn seed_groups(mut output: impl BufRead) -> Option<Vec<String>> {
    let mut groups = Vec::new();
    for _ in 0..GRID_LINES {
        let mut line = String::new();
        if output.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        // `n abcd-x` pairs: the number, then the group with its letter.
        let words: Vec<&str> = line.split_whitespace().collect();
        groups.extend(words.chunks(2).map(|pair| pair[1][..GROUP_LEN].to_owned()));
    }
    Some(groups)
}

/// Reads standard error up to the question and returns the number of the group
/// it asks for (1-based).
fn asked_group(standard_error: &mut ChildStderr) -> usize {
    let mut text = String::new();
    let mut byte = [0_u8; 1];
    while !text.ends_with(QUESTION_END) {
        let read = standard_error.read(&mut byte).unwrap();
        assert_ne!(read, 0, "the run ended before its question: {text}");
        text.push(char::from(byte[0]));
    }
    let (_, after) = text.rsplit_once(QUESTION_START).unwrap();
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

fn opens(profile: &Path) -> Result<(), String> {
    pigeon_sdk::Profile::open_existing_in(
        profile,
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    )
    .map(drop)
    .map_err(|error| error.to_string())
}

/// Runs a creation at `profile`, kills it at `stop`, and asserts the files it
/// left, before anything else opens the path.
fn kill_a_creation_at(stop: KillStop, profile: &Path) {
    match stop {
        KillStop::SeedQuestion => {
            let mut run = CreateIdentity::start_to_the_question(profile, NO_NODE_PORT).unwrap();
            run.kill();
        }
        KillStop::NodeConnection => {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut run = CreateIdentity::start_to_the_question(profile, port).unwrap();
            run.answer();
            let connection = run.wait_for_the_connection(&listener);
            run.kill();
            drop(connection);
        }
    }
    assert_eq!(FilesLeft::of(profile), stop.files_left(), "{stop:?}");
}

/// What a kill at `stop` must leave: nothing that opens and a path a new
/// creation takes, or the profile, which opens.
fn assert_the_outcome_of(stop: KillStop, profile: &Path) {
    match stop {
        KillStop::SeedQuestion => {
            assert!(opens(profile).is_err(), "a killed creation opened");
            let mut again = CreateIdentity::start_to_the_question(profile, NO_NODE_PORT)
                .unwrap_or_else(|refusal| {
                    panic!("a new creation at the path was refused: {refusal}")
                });
            again.answer();
            let notes = again.wait_for_the_end();
            if let Err(error) = opens(profile) {
                panic!("the new creation made no profile that opens ({error}): {notes}");
            }
        }
        KillStop::NodeConnection => opens(profile).unwrap(),
    }
}

#[test]
fn a_killed_create_identity_leaves_no_profile_or_a_whole_one() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let _lock = exclusive_memory_lock();
    for stop in KILL_STOPS {
        let directory = tempfile::tempdir().unwrap();
        let profile = directory.path().join("profile.db");
        kill_a_creation_at(stop, &profile);
        assert_the_outcome_of(stop, &profile);
    }
}
