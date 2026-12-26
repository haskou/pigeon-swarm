// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance tests of `pigeon-cli link-device` on a new device and
//! `pigeon-cli approve-link` on an existing one, two processes of the real
//! binary against a real `pigeon-node`, with real signatures and a real
//! Argon2id at the product cost (flow F06, spec section 3.2 "Linking a
//! device"; tests L1 to L11).
//!
//! The existing device is the first device of the account `notice_support`
//! makes (`account_with_one_device_in`): created and published through the `sdk`,
//! with its own mailbox on the node. The new device's profile does not exist
//! before the test. Each test drives both processes line by line: it writes an
//! answer only after it read the line the answer belongs to, as a user does.
//!
//! The two processes derive at different moments (the existing device at its
//! open and at the gate, the new device at its start and once listed), and the
//! test waits for each step, so one memory slot covers both.

mod abort;
mod flow;
mod key_store;
mod leftover;
mod numbers;
mod refusals;

use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use std::{
    io::{BufRead as _, BufReader, Write as _},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, identity_records::RecordSigner, seed::Seed,
};
use pigeon_sdk::{
    directory::DirectoryClient, new_device_draft::ProfileEnvironment, port::DirectoryConnector,
};
use pigeon_test_support::login_keychain;

use super::notice_support::{OneDevice, PASSWORD, account_with_one_device_in, runtime};
use crate::kdf_slots::KdfSlot;

/// The password of the new device's profile; distinct from the account's.
const NEW_PASSWORD: &str = "LINKING-NEW-DEVICE-PASSWORD-MARKER";
/// A password that is neither; its marker must never be printed.
const WRONG_PASSWORD: &str = "LINKING-WRONG-PASSWORD-MARKER";
/// The network of the existing device's own mailbox.
const NETWORK_HEX: &str = "7075626c6963";
/// How long one step may take: Argon2id at the product cost, under the load of
/// the other heavy tests.
const WAIT: Duration = Duration::from_secs(60);
/// How long a whole test may wait, from its start. Nextest kills a test at
/// 120 s (`.config/nextest.toml`) and reports a TIMEOUT, which proves nothing
/// about a mutant: a step that never comes fails here first, with its streams,
/// as a FAIL, and the rest leaves time to end the processes.
const TEST_BUDGET: Duration = Duration::from_secs(100);

/// When this test started (nextest runs each test in a process of its own):
/// the first call, which `Scene::new` makes.
fn test_start() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

/// The deadline of one step: `WAIT` from now, never past the test's budget.
fn step_deadline() -> Instant {
    (Instant::now() + WAIT).min(test_start() + TEST_BUDGET)
}

/// A slot of the Argon2id memory bound (`exclusive_memory_lock`), taken within
/// the test's budget. The slots are few and a test holds one through both
/// processes, so under a mutant that stalls every test the queue alone would
/// run past nextest's kill: a test that gets no slot in time fails instead. A
/// slot the helper thread takes after that is dropped at once (the send fails).
fn memory_slot() -> KdfSlot {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(super::exclusive_memory_lock());
    });
    let left = (test_start() + TEST_BUDGET).saturating_duration_since(Instant::now());
    receiver
        .recv_timeout(left)
        .unwrap_or_else(|_| panic!("no memory slot within the test budget of {TEST_BUDGET:?}"))
}

/// The warnings and note, word for word.
const W1: &str =
    "Never paste a code someone sent you: paste only the code that your own new device shows now.";
const W2: &str = "Linking sends this account's recovery seed to the new device. The seed is the \
                  whole account: never give it to anyone, and only a new account takes it back.";
const SENT_NOTE: &str = "The recovery seed was already sent to that device and cannot be \
                         recalled: if it is not your device, follow SE-01 (seed exposure: make \
                         a new account).";
/// The last line of each question that takes `yes`.
const SEND_QUESTION_END: &str = "Type yes if the new device shows the same check code:";
const NUMBERS_QUESTION_END: &str = "Type yes if they are the same:";
/// The line of the existing device once the account left.
const SENT_LINE: &str = "Account sent to the new device.";

/// One stream of a running command, read line by line on a thread of its own.
struct Stream {
    lines: Arc<Mutex<Vec<String>>>,
    reader: thread::JoinHandle<()>,
}

impl Stream {
    fn read(stream: impl std::io::Read + Send + 'static) -> Self {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&lines);
        let reader = thread::spawn(move || {
            for line in BufReader::new(stream).split(b'\n') {
                let Ok(line) = line else { break };
                kept.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&line).into_owned());
            }
        });
        Self { lines, reader }
    }

    fn text(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }

    /// Every line, once the stream ended.
    fn finish(self) -> String {
        let Self { lines, reader } = self;
        reader.join().unwrap();
        let lines = lines.lock().unwrap();
        lines.join("\n")
    }

    fn find(&self, wanted: &dyn Fn(&str) -> bool) -> Option<String> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .find(|line| wanted(line))
            .cloned()
    }
}

/// A running command of the binary whose standard input the test writes.
struct Live {
    name: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    out: Stream,
    err: Stream,
}

/// A finished command.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Live {
    fn spawn(name: &'static str, arguments: &[&str], log: &str) -> Self {
        assert!(
            name != "link-device" || !login_keychain::is_the_key_store_of(std::env::consts::OS),
            "this program would make an item in the login keychain: end the test before"
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
            .env_remove("SSLKEYLOGFILE")
            .env("RUST_LOG", log)
            .env("NO_COLOR", "1")
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-cli");
        let stdin = child.stdin.take();
        let out = Stream::read(child.stdout.take().unwrap());
        let err = Stream::read(child.stderr.take().unwrap());
        Self {
            name,
            child,
            stdin,
            out,
            err,
        }
    }

    fn streams(&self) -> String {
        format!(
            "{}\nstdout:\n{}\nstderr:\n{}",
            self.name,
            self.out.text(),
            self.err.text()
        )
    }

    /// Writes `line` and its line feed. A command that ended closed its end;
    /// that is not the failure under test, so the error is dropped.
    fn write_line(&mut self, line: &str) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin
                .write_all(format!("{line}\n").as_bytes())
                .and_then(|()| stdin.flush());
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin.write_all(bytes).and_then(|()| stdin.flush());
        }
    }

    /// Ends standard input.
    fn close(&mut self) {
        self.stdin = None;
    }

    /// Waits for a line of `stream` that `wanted` accepts.
    fn wait(&mut self, on_stdout: bool, wanted: &dyn Fn(&str) -> bool, what: &str) -> String {
        let deadline = step_deadline();
        loop {
            let stream = if on_stdout { &self.out } else { &self.err };
            if let Some(line) = stream.find(wanted) {
                return line;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                // The stream may still hold the last lines: one more look.
                thread::sleep(Duration::from_millis(200));
                let stream = if on_stdout { &self.out } else { &self.err };
                if let Some(line) = stream.find(wanted) {
                    return line;
                }
                panic!("ended ({status}) before {what}\n{}", self.streams());
            }
            assert!(
                Instant::now() < deadline,
                "no {what} within {WAIT:?} or the test budget of {TEST_BUDGET:?}\n{}",
                self.streams()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits for a line of standard error that contains `text`.
    fn wait_err(&mut self, text: &str) -> String {
        self.wait(false, &|line| line.contains(text), text)
    }

    /// Whether standard error holds `text` now.
    fn err_has(&self, text: &str) -> bool {
        self.err.text().contains(text)
    }

    /// Sends SIGINT, what Ctrl-C sends.
    fn interrupt(&self) {
        let status = Command::new("kill")
            .args(["-INT", &self.child.id().to_string()])
            .status()
            .expect("cannot run kill");
        assert!(status.success());
    }

    /// Waits for the end of the command, standard input left as it is.
    fn finish(mut self) -> Run {
        let deadline = step_deadline();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                self.child.kill().unwrap();
                self.child.wait().unwrap();
                panic!(
                    "still running after {WAIT:?} or the test budget of {TEST_BUDGET:?}\n{}",
                    self.streams()
                );
            }
            thread::sleep(Duration::from_millis(50));
        };
        self.stdin = None;
        let Self { out, err, .. } = self;
        Run {
            code: status.code(),
            stdout: out.finish(),
            stderr: err.finish(),
        }
    }
}

impl Run {
    fn expect_code(&self, code: i32) -> &Self {
        assert_eq!(
            self.code,
            Some(code),
            "exit code\nstdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
        self
    }

    /// Asserts that the last line of standard error is `line`.
    fn expect_last_line(&self, line: &str) -> &Self {
        assert_eq!(
            self.stderr.lines().last(),
            Some(line),
            "stderr:\n{}",
            self.stderr
        );
        self
    }

    /// No password of the test in either stream.
    fn expect_no_password(&self) -> &Self {
        let all = format!("{}{}", self.stdout, self.stderr);
        for marker in [PASSWORD, NEW_PASSWORD, WRONG_PASSWORD] {
            assert!(!all.contains(marker), "a password is printed: {all}");
        }
        self
    }
}

/// The account and the path the new device's profile is made at.
struct Scene {
    account: OneDevice,
    new_profile: PathBuf,
}

impl Scene {
    fn new() -> Self {
        Self::in_environment(&super::notice_fixture_environment())
    }

    /// As [`Scene::new`], with the profile of the existing device made in
    /// `environment`: a test of its key store passes the real one.
    fn in_environment(environment: &ProfileEnvironment) -> Self {
        test_start();
        let account = {
            let _slot = memory_slot();
            account_with_one_device_in(environment)
        };
        let new_profile = account.directory.path().join("new.db");
        Self {
            account,
            new_profile,
        }
    }

    fn address(&self) -> &str {
        &self.account.address
    }

    fn existing_profile(&self) -> &Path {
        &self.account.first_profile
    }

    /// `link-device`, its password line written.
    fn link_device(&self, log: &str) -> Live {
        let mut live = Live::spawn(
            "link-device",
            &[
                "link-device",
                "--profile",
                &self.new_profile.to_string_lossy(),
                "--node",
                self.address(),
            ],
            log,
        );
        live.write_line(NEW_PASSWORD);
        live
    }

    /// `approve-link`, its opening password line written.
    fn approve_link(&self, log: &str) -> Live {
        self.approve_link_in(NETWORK_HEX, log)
    }

    /// As [`Self::approve_link`], with `network` as the network of the command.
    fn approve_link_in(&self, network: &str, log: &str) -> Live {
        let mut live = Live::spawn(
            "approve-link",
            &[
                "approve-link",
                "--profile",
                &self.existing_profile().to_string_lossy(),
                "--node",
                self.address(),
                "--network",
                network,
            ],
            log,
        );
        live.write_line(PASSWORD);
        live
    }

    /// The version of the `DeviceList` the node serves for the account.
    fn served_version(&self) -> u64 {
        self.served_list().version()
    }

    /// The `DeviceList` the node serves, verified under the account's keys.
    fn served_list(&self) -> VerifiedDeviceList {
        let seed = Seed::from_provisioning(self.account.seed.as_bytes()).unwrap();
        let keys = RecordSigner::new(&seed.identity().unwrap(), &seed.identity_pq().unwrap())
            .unwrap()
            .keys()
            .clone();
        runtime().block_on(async {
            let mut directory = DirectoryClient::new(
                crate::notice_support::connector()
                    .connect_directory(pigeon_sdk::port::NetworkEntry::public(), self.address())
                    .await
                    .unwrap(),
            );
            let bytes = directory
                .fetch_device_list(*keys.account_id().as_bytes())
                .await
                .unwrap()
                .of_contact(&crate::another_account())
                .unwrap();
            VerifiedDeviceList::verify(&bytes, &keys, None).unwrap()
        })
    }

    /// The active devices of the list the node serves: id and key.
    fn served_active(&self) -> Vec<(DeviceId, DeviceAuthPublicKey)> {
        self.served_list().devices().active()
    }
}

/// The code `link-device` printed on standard output, and its check code.
fn shown_code(new: &mut Live) -> (String, String) {
    let code = new.wait(true, &|line| line.starts_with("PSW1"), "the code");
    new.wait_err("Waiting for the existing device.");
    let check = new.wait_err("Check code: ");
    (code, check)
}

/// The value after `label: ` in `line`.
fn value_of<'line>(line: &'line str, label: &str) -> &'line str {
    line.split_once(&format!("{label}: "))
        .unwrap_or_else(|| panic!("no {label} in {line:?}"))
        .1
}

/// Drives `approve-link` up to and including its send question: W1, the code
/// line, and the question with its check code, which it returns.
fn up_to_the_send_question(existing: &mut Live, code: &str) -> String {
    existing.wait_err(W1);
    existing.write_line(code);
    existing.wait_err(SEND_QUESTION_END);
    existing.wait_err("Check code: ")
}

/// Drives both commands from the code `new` showed up to the two
/// account-number questions, after the send: returns the account number line
/// each side shows (new, existing).
fn up_to_the_account_numbers(new: &mut Live, existing: &mut Live, code: &str) -> (String, String) {
    up_to_the_send_question(existing, code);
    existing.write_line("yes");
    existing.write_line(PASSWORD);
    existing.wait_err(SENT_LINE);
    existing.wait_err(NUMBERS_QUESTION_END);
    let on_existing = existing.wait_err("Account number: ");
    new.wait_err(NUMBERS_QUESTION_END);
    let on_new = new.wait_err("Account number: ");
    (on_new, on_existing)
}

/// Where `text` first appears in `stream`; panics when it does not.
fn position(stream: &str, text: &str) -> usize {
    stream
        .find(text)
        .unwrap_or_else(|| panic!("{text:?} is not in:\n{stream}"))
}

/// The line `pigeon-cli` prints for a failure with `text`.
fn failure(text: &str) -> String {
    format!("pigeon-cli: {text}")
}
