// SPDX-License-Identifier: AGPL-3.0-only
//! What `devices` and `receive` show of an own-mailbox rotation that has not
//! finished (card PS-1437, criteria 2 to 4; spec section 4.5.7, "When the
//! rotation runs"; the split of criterion 4 of PS-1266), through the real binary,
//! a real `pigeon-node`, real signatures and a real Argon2id.
//!
//! The rotation starts when a revocation is kept: the schedule of the own
//! mailbox gets a round with a deadline one to 48 hours ahead (ADR 0027 section
//! 2.8), so a one-shot `devices` finds the round in the store and nothing in
//! memory. The first device of the account holds its mailbox in the network
//! `public` (`publish_inbox`), as a device that ran `receive` does.
//!
//! Each test builds an account with a node and several profiles, which costs
//! many derivations at the product cost behind two memory slots, so the cases
//! that share an account are one test, with each assertion naming what it kills.
//!
//! The retry status that `receive` prints while a node does not accept the new
//! key lives in the memory of one run and needs a node that loses an answer; its
//! lines are tested in `commands/recheck.rs` (`tests/receive_status`). Here
//! `receive` is run for real where nothing is pending, which proves that it ends
//! and that it prints the stored rotation nowhere.
//!
//! The helpers are this module's own: the ones of `device_commands` are private
//! to it (PS-1439 owns that folder).

use std::{
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    log_forms::{self, Watched},
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceFingerprint, Libp2pConnector, MailboxVault as _, Messenger, NetworkId, NodeRoles,
    Profile, directory::DirectoryClient, port::DirectoryConnector,
};

use crate::{
    kdf_slots::exclusive_memory_lock,
    notice_support::{Fixture, PASSWORD, account_with_a_second_device, observe_own_list, reopen},
};

/// The network the node serves and the first device keeps its mailbox in.
const NETWORK: &[u8] = b"public";
/// `NETWORK` as `--network` takes it.
const NETWORK_HEX: &str = "7075626c6963";
/// The line `devices` prints for a rotation that is not finished in `public`.
const NOT_FINISHED: &str =
    "mailbox rotation not finished in network 7075626c6963: it continues at the next receive";

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// What a run of the binary did.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    /// Asserts the exit code, with both streams in the message.
    fn expect_code(&self, code: i32) -> &Self {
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
        for secret in [PASSWORD, fixture.seed.as_str()] {
            assert!(!all.contains(secret), "a secret is printed: {all}");
        }
        self
    }
}

/// Runs the product binary with `arguments` and `stdin` (closed after it), while
/// it holds one of the memory slots of the real Argon2id. A command that hangs
/// is ended by the timeout of nextest.
fn run(arguments: &[&str], stdin: &str) -> Run {
    let _slot = exclusive_memory_lock();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-cli"))
        .env_remove("SSLKEYLOGFILE")
        .env("RUST_LOG", "warn")
        .env("NO_COLOR", "1")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-cli");
    // A command that refuses before it reads everything closes its end: the
    // write may fail, and that is not the failure under test.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let output = child.wait_with_output().unwrap();
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// `devices` on the profile at `profile`, with the password line.
fn devices(profile: &Path) -> Run {
    run(
        &["devices", "--profile", &profile.to_string_lossy()],
        &format!("{PASSWORD}\n"),
    )
}

/// `revoke-device` of `device`, confirmed: the open password, `yes`, the
/// password of the revocation.
fn revoke(fixture: &Fixture, device: u8) -> Run {
    run(
        &[
            "revoke-device",
            "--profile",
            &fixture.first_profile.to_string_lossy(),
            "--node",
            &fixture.address,
            "--device",
            &device.to_string(),
        ],
        &format!("{PASSWORD}\nyes\n{PASSWORD}\n"),
    )
}

/// Opens the profile at `path` in the environment of the fixture, holding a
/// memory slot for the derivation.
fn open(path: &Path) -> Profile {
    let _slot = exclusive_memory_lock();
    reopen(path, PASSWORD.as_bytes())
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
        Self {
            a_id: a.device_id().get(),
            b_id: b.device_id().get(),
            a_key: a.device().auth_key().public_key().unwrap(),
            b_key: b.device().auth_key().public_key().unwrap(),
        }
    }

    fn a_fingerprint(&self) -> String {
        DeviceFingerprint::of(&self.a_key).to_string()
    }

    fn b_fingerprint(&self) -> String {
        DeviceFingerprint::of(&self.b_key).to_string()
    }
}

/// One row as `devices` prints it.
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

/// The account of two devices whose first device holds the second in its own
/// list, with the profiles closed (`notice_support`, then the public re-check of
/// the first device, which adopts the served list).
fn linked_account() -> Fixture {
    let fixture = {
        let _slot = exclusive_memory_lock();
        account_with_a_second_device()
    };
    let _slot = exclusive_memory_lock();
    let (profile, events) = observe_own_list(&fixture);
    drop((profile, events));
    fixture
}

/// The first device keeps a mailbox in `public`, registered at the node at
/// version 1: what `receive` leaves behind. The profile is closed again.
fn give_the_first_device_a_mailbox(fixture: &Fixture) {
    let roles = NodeRoles::choose(std::slice::from_ref(&fixture.address)).unwrap();
    let profile = open(&fixture.first_profile);
    runtime().block_on(async {
        let messenger = Messenger::new(Libp2pConnector, &profile, Arc::new(SystemClock)).unwrap();
        drop(messenger.publish_inbox(&network(), &roles).await.unwrap());
    });
}

/// An account whose first device holds a mailbox and holds the second device.
fn account_with_a_mailbox() -> (Fixture, Known) {
    let fixture = linked_account();
    give_the_first_device_a_mailbox(&fixture);
    let known = Known::of(&fixture);
    (fixture, known)
}

/// The sibling is revoked through the binary, as a user does.
fn revoke_the_sibling(fixture: &Fixture, known: &Known) {
    revoke(fixture, known.b_id).expect_code(0);
}

/// The device removes itself at the node, as its own `Profile` does through the
/// `sdk`.
fn remove_at_the_node(fixture: &Fixture, profile: &Path) {
    let _slot = exclusive_memory_lock();
    let device = reopen(profile, PASSWORD.as_bytes());
    let authorization = device.authorize(PASSWORD.as_bytes()).unwrap();
    runtime().block_on(async {
        let mut directory = DirectoryClient::new(
            Libp2pConnector
                .connect_directory(&fixture.address)
                .await
                .unwrap(),
        );
        device
            .publish_own_key_revocation(authorization, &mut directory)
            .await
            .unwrap();
    });
}

/// The lines of `stdout` that tell of a rotation.
fn rotation_lines(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter(|line| line.contains("mailbox rotation"))
        .collect()
}

/// Whether `text` holds a run of at least `length` characters of `accepts`.
fn has_run(text: &str, length: usize, accepts: impl Fn(char) -> bool) -> bool {
    let mut run = 0;
    for character in text.chars() {
        if accepts(character) {
            run += 1;
            if run >= length {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// The mailbox id of the first device, as it must never be printed.
fn mailbox_id_of(profile: &Profile) -> Vec<u8> {
    profile
        .load(&network())
        .unwrap()
        .expect("a mailbox")
        .mailbox_id()
        .as_bytes()
        .to_vec()
}

/// Criteria 2 to 4, one account. Before any revocation `devices` prints no
/// rotation line (a mailbox is held and a sibling is listed). The user then
/// revokes the sibling and lists the devices: after the two rows one line says
/// that the rotation of the mailbox is not finished, with the network, and
/// nothing else: no key of the account in any printed form, no mailbox id, no
/// long run of hexadecimal or base64 text. Listing leaves the profile file as
/// it was, byte for byte, however often it runs (no seal, no clamp, no
/// committed transaction), and `receive`, which continues the rotation, prints
/// no line about a round that is not due (it shows the live status, not the
/// store) and ends at its timeout (the status loop stops with the command).
/// Kills: a line printed always, no line (the state lost with the process), the
/// line before the rows or on standard error, another network text, a line that
/// names the revoked key, the mailbox id, the version or a deadline, a read that
/// stores the clamp or seals a due round, a `receive` that prints the stored
/// rotation as `devices` does, a status loop that outlives the command.
#[test]
fn devices_says_after_the_rows_that_a_rotation_is_not_finished_and_writes_and_leaks_nothing() {
    let (fixture, known) = account_with_a_mailbox();
    let mailbox_id = mailbox_id_of(&open(&fixture.first_profile));
    let none_yet = devices(&fixture.first_profile);
    none_yet.expect_code(0);
    assert_eq!(rotation_lines(&none_yet.stdout), Vec::<&str>::new());
    assert_eq!(rotation_lines(&none_yet.stderr), Vec::<&str>::new());
    revoke_the_sibling(&fixture, &known);
    let before = std::fs::read(&fixture.first_profile).unwrap();

    let run = devices(&fixture.first_profile);

    run.expect_code(0).expect_no_secret(&fixture);
    let lines: Vec<&str> = run.stdout.lines().collect();
    let mut rows = rows_of(&run.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "active", true),
        row(known.b_id, &known.b_fingerprint(), "revoked", false),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", run.stdout);
    assert_eq!(lines.len(), 3, "two rows and one line: {}", run.stdout);
    assert_eq!(lines[2], NOT_FINISHED, "after the rows: {}", run.stdout);
    assert_eq!(rotation_lines(&run.stderr), Vec::<&str>::new());
    let all = format!("{}\n{}", run.stdout, run.stderr);
    log_forms::assert_no_leaks(
        &all,
        &[
            Watched::bytes("the revoked device key", &known.b_key.serialize()),
            Watched::bytes("the own device key", &known.a_key.serialize()),
            Watched::bytes("the mailbox id", &mailbox_id),
            Watched::text("the seed", &fixture.seed),
        ],
    );
    assert!(
        !has_run(&all, 64, |c| c.is_ascii_hexdigit()),
        "a run of hexadecimal digits: {all}"
    );
    assert!(
        !has_run(&all, 43, |c| c.is_ascii_alphanumeric()
            || "+/-_=".contains(c)),
        "a run of base64 text: {all}"
    );
    devices(&fixture.first_profile).expect_code(0);
    assert_eq!(
        std::fs::read(&fixture.first_profile).unwrap(),
        before,
        "the profile file changed"
    );

    let card = fixture.directory.path().join("receive.card");
    let received = run_receive(&fixture, &card);

    assert_eq!(
        received.code,
        Some(1),
        "no message came: {}",
        received.stderr
    );
    assert_eq!(received.stdout, "");
    assert_eq!(rotation_lines(&received.stderr), Vec::<&str>::new());
    log_forms::assert_no_leaks(
        &format!("{}\n{}", received.stdout, received.stderr),
        &[
            Watched::bytes("the revoked device key", &known.b_key.serialize()),
            Watched::bytes("the mailbox id", &mailbox_id),
            Watched::text("the seed", &fixture.seed),
        ],
    );
}

/// `receive` on the first device's profile with a wait of one second.
fn run_receive(fixture: &Fixture, card: &Path) -> Run {
    run(
        &[
            "receive",
            "--profile",
            &fixture.first_profile.to_string_lossy(),
            "--node",
            &fixture.address,
            "--network",
            NETWORK_HEX,
            "--card-out",
            &card.to_string_lossy(),
            "--timeout-secs",
            "1",
        ],
        &format!("{PASSWORD}\n"),
    )
}

/// Criterion 2. The rotation is of a mailbox: a device that holds none in any
/// network has nothing to rotate after a revocation, and says nothing. Kills:
/// a line for a network the device holds no mailbox in.
#[test]
fn devices_prints_no_rotation_line_for_a_device_that_holds_no_mailbox() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    revoke_the_sibling(&fixture, &known);

    let run = devices(&fixture.first_profile);

    run.expect_code(0);
    assert_eq!(rotation_lines(&run.stdout), Vec::<&str>::new());
}

/// Criterion 2. A device that was removed from the account rotates nothing,
/// although its schedule still holds the round of an earlier revocation, so its
/// listing carries no line. The same listing says it before the removal.
/// Kills: a read that does not ask whether the own key is revoked, a second
/// copy of that rule.
#[test]
fn devices_of_a_removed_device_prints_no_rotation_line_though_a_round_is_stored() {
    let (fixture, known) = account_with_a_mailbox();
    remove_at_the_node(&fixture, &fixture.second_profile);
    {
        let _slot = exclusive_memory_lock();
        let (profile, events) = observe_own_list(&fixture);
        drop((profile, events));
    }
    let before = devices(&fixture.first_profile);
    before.expect_code(0);
    assert_eq!(
        rotation_lines(&before.stdout),
        vec![NOT_FINISHED],
        "control: the round of the revoked sibling is stored: {}",
        before.stdout
    );

    revoke(&fixture, known.a_id).expect_code(0);
    let after = devices(&fixture.first_profile);

    after.expect_code(0);
    assert!(
        rows_of(&after.stdout)
            .contains(&row(known.a_id, &known.a_fingerprint(), "removed", true).as_str()),
        "this device is removed: {}",
        after.stdout
    );
    assert_eq!(rotation_lines(&after.stdout), Vec::<&str>::new());
}
