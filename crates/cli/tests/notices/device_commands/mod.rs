// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance tests of PS-1266 (card PS-1390, a T card): `pigeon-cli devices` and
//! `pigeon-cli revoke-device` through the real binary, a real `pigeon-node`, real
//! signatures and a real Argon2id, as `tests/notices.rs` does for the notice
//! (flow F07, spec section 3.2 "Revoking a device"; test design T1 to T10 of the
//! holder note HOLDER PS-1266).
//!
//! The account is the one of `notice_support`: the first device (`A`, the profile
//! the command opens) created and published through the `sdk`, a second device
//! (`B`) recovered from the seed through the `sdk` and listed by the node, and `A`
//! having learned the served list through the public re-check, so its held list
//! holds `B`. Nothing here asks the `cli` to derive a state: the tests check what
//! the one `sdk` read of the own device rows says, through what the binary prints.
//!
//! Every test names the survivor it kills. On the skeleton of PS-1390 each fails
//! by assertion: the commands exist (hidden) and print nothing, exit 0 and change
//! nothing.
//!
//! The contract these tests fix, from the holder note:
//!
//! - `devices --profile P [--password-file F]`: one line per row on standard
//!   output, `device <id>  fingerprint <XXXX-XXXX-XXXX-XXXX>  <state>` and, on the
//!   row of this device, `  (this device)` after the state; the state is one of
//!   `active`, `standby`, `revoked`, `removed`.
//! - `revoke-device --profile P [--password-file F] --node <addr> --device <id>`:
//!   the password line, then (after the confirmation on standard error) the
//!   answer line, then a fresh password line, in this order on standard input.

mod counterexamples;
mod kept;
mod listing;
mod refusals;
mod revoke_flow;
mod trace_logging;

use std::{
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::{AccountKeys, RecordSigner, device_list::DeviceStatus},
    seed::Seed,
};
use pigeon_sdk::{
    DeviceFingerprint, Libp2pConnector, Profile, VerifiedOwnList, directory::DirectoryClient,
    port::DirectoryConnector,
};

use super::{
    kdf_slots::exclusive_memory_lock,
    notice_support::{Fixture, PASSWORD, account_with_a_second_device, observe_own_list, reopen},
};

/// A password that is not the one of the profiles; its marker must never be
/// printed.
const WRONG_PASSWORD: &str = "PS1390-WRONG-PASSWORD-MARKER";
/// The refusal for an answer that is not exactly `yes` (holder item 1g).
const NOT_YES: &str = "pigeon-cli: not revoked: the answer was not yes; nothing was signed";
/// The text that opens the question `revoke-device` asks.
const QUESTION_START: &str = "Type yes to revoke device";
/// How long a command may take before the test gives up on it: Argon2id at the
/// product cost runs a few times, and under load behind the other heavy tests.
const WAIT: Duration = Duration::from_secs(120);

/// Whether the test closes the standard input of the command after it wrote its
/// bytes. A command that wrongly reads one more line after a refusal blocks on
/// `KeepOpen` and runs into [`WAIT`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    /// Closed after the bytes: the end of input follows them.
    Closed,
    /// Left open until the command ends.
    KeptOpen,
}

/// What a run of the binary did.
struct Run {
    /// The exit code; `None` for a command that had to be killed.
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// The command was still waiting for input or output at [`WAIT`].
    timed_out: bool,
}

impl Run {
    /// Asserts the exit code, with both streams in the message.
    fn expect_code(&self, code: i32) -> &Self {
        assert!(
            !self.timed_out,
            "the command was still waiting after {WAIT:?}\nstdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        assert_eq!(
            self.code,
            Some(code),
            "exit code\nstdout: {}\nstderr: {}",
            self.stdout,
            self.stderr
        );
        self
    }

    /// No password and no seed in either stream.
    fn expect_no_secret(&self, fixture: &Fixture) -> &Self {
        let all = format!("{}{}", self.stdout, self.stderr);
        for secret in [PASSWORD, WRONG_PASSWORD, fixture.seed.as_str()] {
            assert!(!all.contains(secret), "a secret is printed: {all}");
        }
        self
    }
}

/// Runs the product binary with `arguments` and `stdin`, with the log level
/// `log`, while it holds one of the memory slots of the real Argon2id.
fn run(arguments: &[&str], stdin: &str, input: Input, log: &str) -> Run {
    let _slot = exclusive_memory_lock();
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
    let mut pipe = child.stdin.take().unwrap();
    // A command that refuses before it reads everything closes its end: the
    // write may fail, and that is not the failure under test.
    let _ = pipe.write_all(stdin.as_bytes());
    let held = (input == Input::KeptOpen).then_some(pipe);
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    drop(held);
    Run {
        code: status.and_then(|status| status.code()),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
        timed_out: status.is_none(),
    }
}

/// Reads `stream` to its end on a thread of its own, as text.
fn collect(mut stream: impl std::io::Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// A run that needs no profile and no memory slot: the help and the parser.
fn run_light(arguments: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .expect("cannot start pigeon-cli");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        timed_out: false,
    }
}

/// `devices` on the profile at `profile`, with the password line.
fn devices(profile: &Path, password: &str) -> Run {
    run(
        &["devices", "--profile", &profile.to_string_lossy()],
        &format!("{password}\n"),
        Input::Closed,
        "warn",
    )
}

/// `revoke-device` of `device` on the profile at `profile` against the node at
/// `address`, with `stdin` and `input`.
fn revoke(profile: &Path, address: &str, device: u8, stdin: &str, input: Input) -> Run {
    revoke_logging(profile, address, device, stdin, input, "warn")
}

/// As [`revoke`], with the log levels `log`.
fn revoke_logging(
    profile: &Path,
    address: &str,
    device: u8,
    stdin: &str,
    input: Input,
    log: &str,
) -> Run {
    run(
        &[
            "revoke-device",
            "--profile",
            &profile.to_string_lossy(),
            "--node",
            address,
            "--device",
            &device.to_string(),
        ],
        stdin,
        input,
        log,
    )
}

/// The stdin of a confirmed revocation: the open password, `yes`, the password
/// of the revocation.
fn confirmed() -> String {
    format!("{PASSWORD}\nyes\n{PASSWORD}\n")
}

/// The two devices of the account, as their own profiles know them.
struct Known {
    a_id: u8,
    b_id: u8,
    a_key: DeviceAuthPublicKey,
    b_key: DeviceAuthPublicKey,
}

impl Known {
    fn of(fixture: &Fixture) -> Self {
        let a = open(&fixture.first_profile);
        let b = open(&fixture.second_profile);
        let known = Self {
            a_id: a.device_id().get(),
            b_id: b.device_id().get(),
            a_key: a.device().auth_key().public_key().unwrap(),
            b_key: b.device().auth_key().public_key().unwrap(),
        };
        assert_ne!(known.a_id, known.b_id, "two devices, two ids");
        known
    }

    fn a_fingerprint(&self) -> String {
        DeviceFingerprint::of(&self.a_key).to_string()
    }

    fn b_fingerprint(&self) -> String {
        DeviceFingerprint::of(&self.b_key).to_string()
    }
}

/// One row as `devices` prints it (the contract in the module documentation).
fn row(id: u8, fingerprint: &str, state: &str, this_device: bool) -> String {
    let mark = if this_device { "  (this device)" } else { "" };
    format!("device {id}  fingerprint {fingerprint}  {state}{mark}")
}

/// The lines of `stdout` that are rows.
fn rows_of(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter(|line| line.starts_with("device "))
        .collect()
}

/// Opens the profile at `path` in the environment of the fixture, holding a
/// memory slot for the derivation.
fn open(path: &Path) -> Profile {
    let _slot = exclusive_memory_lock();
    reopen(path, PASSWORD.as_bytes())
}

/// The account of two devices whose first device holds the second in its own
/// list, with the profiles closed (`notice_support`, then the public re-check of
/// the first device, which adopts the served list).
fn linked_account() -> Fixture {
    let fixture = {
        let _slot = exclusive_memory_lock();
        account_with_a_second_device()
    };
    {
        let _slot = exclusive_memory_lock();
        let (profile, events) = observe_own_list(&fixture);
        drop(events);
        drop(profile);
    }
    let served = served_list(&fixture).version();
    assert_eq!(
        kept_version(&fixture.first_profile, &fixture),
        served,
        "precondition: the first device holds the served list"
    );
    assert!(served >= 2, "precondition: the second device is listed");
    fixture
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The seed and the account keys of the fixture's account, as a holder of the
/// seed has them (the sdk gives no key out).
fn holder(fixture: &Fixture) -> (Seed, AccountKeys) {
    let seed = Seed::from_provisioning(fixture.seed.as_bytes()).unwrap();
    let keys = RecordSigner::new(&seed.identity().unwrap(), &seed.identity_pq().unwrap())
        .unwrap()
        .keys()
        .clone();
    (seed, keys)
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// The `DeviceList` the node serves now, verified under the account's keys.
fn served_list(fixture: &Fixture) -> VerifiedOwnList {
    let (seed, keys) = holder(fixture);
    runtime().block_on(async {
        let bytes = directory_of(&fixture.address)
            .await
            .fetch_device_list(*keys.account_id().as_bytes())
            .await
            .unwrap()
            .for_recovery(&seed)
            .unwrap();
        VerifiedOwnList::verify(bytes, &keys).unwrap()
    })
}

/// The version of the `DeviceList` that the profile at `profile` kept.
fn kept_version(profile: &Path, fixture: &Fixture) -> u64 {
    let (_, keys) = holder(fixture);
    open(profile)
        .published_records(keys.account_id())
        .unwrap()
        .expect("the profile kept a list")
        .device_list()
        .version()
}

/// Asserts that the node serves version `version` and that each key in
/// `revoked` is revoked in that list.
fn assert_served(fixture: &Fixture, version: u64, revoked: &[&DeviceAuthPublicKey]) {
    let served = served_list(fixture);
    assert_eq!(served.version(), version, "the version the node serves");
    for key in revoked {
        assert!(
            matches!(served.devices().status(key), Some(DeviceStatus::Revoked(_))),
            "the node serves the key as revoked"
        );
    }
}

/// Asserts that `key` is listed and not revoked in the list the node serves.
fn assert_listed(fixture: &Fixture, key: &DeviceAuthPublicKey) {
    let served = served_list(fixture);
    assert!(
        !matches!(
            served.devices().status(key),
            None | Some(DeviceStatus::Revoked(_))
        ),
        "the node serves the key as listed"
    );
}

/// The device removes itself at the node, as its own `Profile` does through the
/// `sdk` (the one other way to make a list v+1 that the test has).
fn remove_at_the_node(fixture: &Fixture, profile: &Path) {
    let _slot = exclusive_memory_lock();
    let device = reopen(profile, PASSWORD.as_bytes());
    let authorization = device.authorize(PASSWORD.as_bytes()).unwrap();
    runtime().block_on(async {
        let mut directory = directory_of(&fixture.address).await;
        device
            .publish_own_key_revocation(authorization, &mut directory)
            .await
            .unwrap();
    });
}
