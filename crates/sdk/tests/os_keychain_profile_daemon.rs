// SPDX-License-Identifier: AGPL-3.0-only
//! A profile on tier T1 through the product path, against a real Secret Service
//! (card PS-959, holder SL-HOLD-PS959-r2 D1 to D7 and SL-HOLD-PS959-r3 5/8 D9;
//! ADR 0008 sections 2.3 and 2.10).
//!
//! The profile entries take their T1 store from `os_keychain_source()` only, so
//! these tests reach the real `gnome-keyring-daemon` of the session that
//! `tools/dev/secret-service/session.sh` starts. They are `#[ignore]` and run only
//! under `just secret-service`; without the daemons they panic, never skip. The
//! oracle is `tools/dev/secret-service/control.py`, which reads and changes the
//! store beside the adapter.
//!
//! The link test (L-daemon, holder SL-HOLD-PS959-r3 5/8, in place of D8) runs a
//! real linking against two real `pigeon-node` binaries, the way flow F06 does
//! (`tests/f06_link_device.rs`), and activates the new device on the real
//! keyring.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use pigeon_crypto::{account::AccountId, device::DeviceId, write_grant::WriteGrant};
use pigeon_net::directory::RecordKind;
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::profile::{KeyProtection, KeyStoreClass};
use pigeon_sdk::{
    Confirmation, DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, PublishRequest,
    SEED_GROUP_LEN, begin_identity,
    directory::{DirectoryClient, FetchKind},
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice,
        ReplyEvent, ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    new_device_draft::{DraftEnvironment, MemoryDrafter},
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_sdk::{Profile, ProfileError};
use pigeon_store::key_files::{KeyFiles, PlatformFiles};
use pigeon_store::own_mailboxes::OwnMailbox;
use support::node_process::NodeProcess;

const SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const PASSWORD: &str = "a long test password for the t1 profile";

/// The prefix of every T1 item name (the 160-byte layout of PS-966).
const NAME_PREFIX: &[u8] = b"pigeon-swarm-t1:";

/// The length of a T1 item name.
const NAME_LEN: usize = 160;

/// The kind byte of tier T1 in the key file and the locator (ADR 0008 2.8).
const T1_KIND: u8 = 0x10;

fn in_the_stage() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    control(&["start-keyring"]);
}

/// The oracle script (tools/dev/secret-service/control.py).
fn control(arguments: &[&str]) -> String {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(arguments)
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "control {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("the control script prints text")
}

fn database(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("profile.db")
}

fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The item name the T1 locator of `database` holds: `[version, kind, name]`.
fn name_on_disk(database: &Path) -> Vec<u8> {
    let bytes = std::fs::read(sibling(database, ".locator-10")).expect("a T1 locator");
    assert_eq!(&bytes[..2], &[1, T1_KIND], "a locator of kind 0x10");
    bytes[2..].to_vec()
}

/// The account attribute of a T1 name: what follows its prefix.
fn account_of(name: &[u8]) -> String {
    String::from_utf8(name[NAME_PREFIX.len()..].to_vec()).expect("an ASCII name")
}

/// The object paths of the items stored for `name`.
fn items_of(name: &[u8]) -> Vec<String> {
    control(&["search", &account_of(name)])
        .lines()
        .map(|line| {
            line.split_once(' ')
                .expect("a state and a path")
                .1
                .to_owned()
        })
        .collect()
}

fn item_count() -> usize {
    control(&["count"]).trim().parse().expect("a count")
}

/// Every file of the directory with its bytes, the lock sidecar left out.
fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| !entry.file_name().to_string_lossy().ends_with(".lock"))
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

fn create(database: &Path) -> Result<Profile, ProfileError> {
    Profile::open_or_create(database, PASSWORD.as_bytes(), SEED)
}

fn open(database: &Path) -> Result<Profile, ProfileError> {
    Profile::open(database, PASSWORD.as_bytes())
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_profile_on_a_real_keyring_is_t1_and_reopens_after_a_keyring_restart() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);

    let created = create(&database).expect("a T1 profile");
    let registration = created.device().registration_id();
    assert_eq!(created.key_protection().unwrap(), KeyProtection::OsKeychain);
    drop(created);
    let name = name_on_disk(&database);
    control(&["stop-keyring"]);
    control(&["start-keyring"]);
    let reopened = open(&database).expect("the T1 profile reopens");

    assert_eq!(name.len(), NAME_LEN);
    assert!(name.starts_with(NAME_PREFIX));
    assert_eq!(
        items_of(&name).len(),
        1,
        "one item for the account of the name"
    );
    assert!(
        !control(&["marks"]).trim().is_empty(),
        "the store mark is there"
    );
    assert_eq!(reopened.device().registration_id(), registration);
    assert!(!sibling(&database, ".t1-attempts").exists());
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_overwritten_item_is_wrong_password_or_factor() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    drop(create(&database).unwrap());
    let item = items_of(&name_on_disk(&database)).remove(0);

    control(&["overwrite", &item, &"5a".repeat(32)]);
    let refused = open(&database);

    assert!(matches!(
        refused,
        Err(ProfileError::Protection(
            pigeon_crypto::error::LocalProtectionError::WrongPasswordOrFactor
        ))
    ));
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_locked_keyring_at_first_run_writes_nothing() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    let items_before = item_count();

    control(&["lock"]);
    let refused = create(&database).err().expect("a refusal");

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(files_of(directory.path()), Vec::new(), "no file is written");
    assert_eq!(item_count(), items_before, "no item is made");
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_locked_keyring_at_unlock_is_temporary_and_files_stay() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    drop(create(&database).unwrap());
    let before = files_of(directory.path());

    control(&["lock"]);
    let refused = open(&database).err().expect("a refusal");

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert_eq!(files_of(directory.path()), before);
}

/// Names the database a child run of
/// [`no_secret_service_at_first_run_is_t2`] creates its profile at.
const NO_SERVICE_CHILD_DATABASE: &str = "PIGEON_NO_SECRET_SERVICE_CHILD_DATABASE";

/// The line the child prints once its creation passed. The parent asserts it, so
/// a child that matched no test (a renamed test, a merged binary) and exited 0
/// after running nothing fails the parent instead of passing it.
const NO_SERVICE_CHILD_MARKER: &str = "no-secret-service-child-ran";

/// The name of the test that the child runs again, for `--exact`. It is derived,
/// not typed: the module path without its first segment (the crate name of this
/// binary) joined with the function name, so it is `name` in a binary of its own
/// and `module::name` when a later merge makes this file a module.
fn child_test_name() -> String {
    let function = "no_secret_service_at_first_run_is_t2";
    match module_path!().split_once("::") {
        Some((_crate_name, module)) => format!("{module}::{function}"),
        None => function.to_owned(),
    }
}

/// A second `dbus-daemon` with no service directory: nothing on it owns or can
/// activate the Secret Service (the platform tests use the same shape). Its
/// configuration is a fixture, so this test writes no file.
struct BusWithoutASecretService {
    child: std::process::Child,
    address: String,
}

impl BusWithoutASecretService {
    fn start() -> Self {
        let config = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/bus-without-a-secret-service.conf");
        let mut child = Command::new("dbus-daemon")
            .arg("--nofork")
            .arg("--print-address=1")
            .arg(format!("--config-file={}", config.display()))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("dbus-daemon is in the derived image");
        let mut address = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut address,
        )
        .unwrap();
        assert!(!address.trim().is_empty(), "the bus did not start");
        Self {
            child,
            address: address.trim().to_owned(),
        }
    }
}

impl Drop for BusWithoutASecretService {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// The creation of a profile in a process whose session bus has no Secret
/// Service: the child run of [`no_secret_service_at_first_run_is_t2`].
fn create_in_a_process_without_a_secret_service(database: &Path) {
    let created = create(database).expect("a T2 profile");
    assert_eq!(
        created.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert!(!sibling(database, ".locator-10").exists());
}

/// ADR 0008 section 2.3 rule 3: a machine with no Secret Service at first run
/// gets T2. Stopping the keyring is no such machine: the session bus of the stage
/// ships the activation file of `gnome-keyring-daemon`, so the first call after
/// the stop starts a locked keyring that answers `StoreLocked`. The creation
/// therefore runs in a child process of this test binary, which a bus with no
/// service directory serves (the process environment is not changed in place:
/// `unsafe_code` is forbidden).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn no_secret_service_at_first_run_is_t2() {
    if let Some(database) = std::env::var_os(NO_SERVICE_CHILD_DATABASE) {
        create_in_a_process_without_a_secret_service(Path::new(&database));
        println!("{NO_SERVICE_CHILD_MARKER}");
        return;
    }
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    let bus = BusWithoutASecretService::start();

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &child_test_name(), "--ignored", "--nocapture"])
        .env(NO_SERVICE_CHILD_DATABASE, &database)
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .output()
        .expect("the test binary can be started");

    assert!(
        child.status.success(),
        "the child run failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    let marker_lines = String::from_utf8_lossy(&child.stdout)
        .lines()
        .filter(|line| line.contains(NO_SERVICE_CHILD_MARKER))
        .count();
    assert_eq!(
        marker_lines,
        1,
        "the child did not run the creation (it printed {marker_lines} marker lines): {}",
        child_test_name()
    );
    assert!(!sibling(&database, ".locator-10").exists());
    let reopened = open(&database).expect("the T2 profile reopens");
    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_deleted_item_is_key_loss_and_deletes_nothing() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    drop(create(&database).unwrap());
    let item = items_of(&name_on_disk(&database)).remove(0);
    let before = files_of(directory.path());

    control(&["delete", &item]);
    let items_after_the_delete = item_count();
    let refused = open(&database).err().expect("a refusal");

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(files_of(directory.path()), before);
    assert_eq!(item_count(), items_after_the_delete);
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn the_t1_value_is_in_no_profile_file_or_log() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    drop(create(&database).unwrap());
    let item = items_of(&name_on_disk(&database)).remove(0);
    // Lower case, as the file texts are compared in lower case below.
    let value_hex = control(&["read", &item]).trim().to_ascii_lowercase();
    let value: Vec<u8> = (0..value_hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value_hex[at..at + 2], 16).unwrap())
        .collect();
    assert_eq!(value.len(), 32);

    drop(open(&database).unwrap());

    for (name, bytes) in files_of(directory.path()) {
        assert!(
            !bytes
                .windows(value.len())
                .any(|window| window == value.as_slice()),
            "{name} holds the raw T1 value"
        );
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        assert!(
            !text.contains(&value_hex),
            "{name} holds the T1 value in hex"
        );
    }
}

/// D9: a locator in the 40-digit layout of card PS-839, which no product caller
/// ever stored, is key loss at an unlock, and nothing is removed for it.
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_ps839_layout_locator_is_key_loss_and_deletes_nothing() {
    in_the_stage();
    let directory = tempfile::tempdir().unwrap();
    let database = database(&directory);
    drop(create(&database).unwrap());
    let mut old_layout = vec![1, T1_KIND];
    old_layout.extend_from_slice(NAME_PREFIX);
    old_layout.extend_from_slice(&[b'0'; 40]);
    let locator = sibling(&database, ".locator-10");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).truncate(true);
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-959 D9): plants a locator of the PS-839 layout over the T1 locator of the test's own scratch profile"
    )]
    let opened = options.open(&locator);
    let mut written = opened.unwrap();
    std::io::Write::write_all(&mut written, &old_layout).unwrap();
    drop(written);
    let items_before = item_count();
    let before = files_of(directory.path());

    let refused = open(&database).err().expect("a refusal");

    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::KeyLost));
    assert_eq!(item_count(), items_before);
    assert_eq!(files_of(directory.path()), before);
}

// ---- L-daemon: a linked device on T1 (holder SL-HOLD-PS959-r3 5/8) ----

/// The network of the link test.
const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The password of the existing device of the link test.
const EXISTING_PASSWORD: &str = "a long test password for the existing device";
/// The password of the linked device.
const NEW_DEVICE_PASSWORD: &str = "a long test password for the linked device";
/// The node that holds the invitation and the records.
const NEW_DEVICE_NODE: usize = 0;
/// The node that holds the mailbox of the existing device.
const EXISTING_DEVICE_NODE: usize = 1;

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes mailboxes and the records of new identities of the
/// network `public`.
fn spawn_node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ]);
    let address = node.address();
    (node, address)
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// Copies the account's two records from `from` to every node of `to`, which
/// is what the replication of the swarms will do. `profile` is the device of
/// the account that reads them: its own served list goes through the
/// observation step (ADR 0027 section 2.2), and it sends the copies.
async fn replicate_records(profile: &Profile, account_id: &AccountId, from: &str, to: &[String]) {
    let mut source = directory_of(from).await;
    let identity_doc = source
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
        .unwrap();
    let records = profile.published_records(account_id).unwrap().unwrap();
    let device_list = source
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .observe(profile, account_id, records.identity_doc().keys())
        .unwrap()
        .into_bytes();
    for (kind, bytes) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        for address in to {
            directory_of(address)
                .await
                .publish_record(kind, bytes.clone(), profile.refuse_when_removed().unwrap())
                .await
                .unwrap();
        }
    }
}

/// The existing device: the first device of a new account, made the way F01
/// does and opened again with the password alone.
async fn first_device(path: &Path, node_address: &str) -> (Profile, DeviceAccount, AccountId) {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let answer = pending
        .expose_for_display(|text| {
            text[group * SEED_GROUP_LEN..(group + 1) * SEED_GROUP_LEN].to_owned()
        })
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    let identity = confirmed
        .open_profile(path, EXISTING_PASSWORD.as_bytes())
        .unwrap();
    identity
        .publish(
            &Libp2pConnector,
            &PublishRequest {
                node_address: node_address.to_owned(),
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: 1,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    drop(identity);
    let profile = Profile::open(path, EXISTING_PASSWORD.as_bytes()).unwrap();
    let account = profile.device_account().unwrap();
    let account_id = account.account_id().unwrap();
    (profile, account, account_id)
}

/// A mailbox of `profile`, registered at the node `address`.
async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile.create(&network(), &SystemClock).unwrap();
    let record = pigeon_crypto::mailbox_registration::MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .register(&record, profile.refuse_when_removed().unwrap())
        .await
        .unwrap();
    profile.mark_registered(&mailbox, address).unwrap();
    mailbox
}

/// Steps 2 and 3 of F06: the existing device registers its mailbox, reads the
/// code as scanned, confirms it and provisions the seed, the records and the
/// grant of that mailbox. Returns the mailbox, where the reply goes.
async fn provision(
    (existing, account, account_id): (&Profile, &DeviceAccount, &AccountId),
    mailbox_node: &str,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    code_text: &str,
) -> OwnMailbox {
    let mailbox = registered_mailbox(existing, mailbox_node).await;
    let existing_key = existing.device().auth_key().public_key().unwrap();
    let carried = CarriedGrant::new(
        GrantSender::of_device(account_id, &existing_key),
        WriteGrant::new(
            network(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        ),
    );
    let existing_linking = existing.linking().clone();
    let offer = existing_linking
        .lock()
        .await
        .offer(&Libp2pConnector, code_text, CodeOrigin::Scanned)
        .await
        .unwrap();
    let confirmed = offer.confirm_displayed_match().unwrap();
    let records = existing.published_records(account_id).unwrap().unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    existing_linking
        .lock()
        .await
        .send(
            confirmed,
            existing.authorize(EXISTING_PASSWORD.as_bytes()).unwrap(),
            existing,
            &OwnDevice {
                account,
                device_key: existing.device().auth_key(),
                identity_doc,
                device_list,
                verified_device_list: records.device_list(),
            },
            vec![carried],
        )
        .await
        .unwrap();
    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    mailbox
}

/// The linking of flow F06 up to the listing of the new device, then its
/// activation: returns the new device's profile path once the profile is
/// written and closed.
async fn link_a_new_device(directory: &Path, addresses: &[String]) -> PathBuf {
    let (existing, account, account_id) =
        first_device(&directory.join("existing.db"), &addresses[NEW_DEVICE_NODE]).await;
    replicate_records(
        &existing,
        &account_id,
        &addresses[NEW_DEVICE_NODE],
        &addresses[1..],
    )
    .await;

    let mut linking = NewDeviceLinking::publish(
        Libp2pConnector,
        &addresses[NEW_DEVICE_NODE..=NEW_DEVICE_NODE],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()),
    )
    .await
    .unwrap();
    let code_text = linking.code().unwrap().to_text();
    let mailbox = provision(
        (&existing, &account, &account_id),
        &addresses[EXISTING_DEVICE_NODE],
        &mut linking,
        &code_text,
    )
    .await;
    let records = existing.published_records(&account_id).unwrap().unwrap();
    let (identity_doc, _) = records.records_to_hand_out().unwrap();

    let existing_linking = existing.linking().clone();

    // The new device confirms and replies.
    let drafter = MemoryDrafter::new(NEW_DEVICE_PASSWORD, DraftEnvironment::system()).unwrap();
    linking.confirm_safety_number().unwrap();
    let nodes = NodeAddresses {
        own_node: addresses[NEW_DEVICE_NODE].clone(),
        reply_node: addresses[EXISTING_DEVICE_NODE].clone(),
        directory_nodes: addresses.to_vec(),
    };
    assert_eq!(
        linking
            .send_reply(&Libp2pConnector, &drafter, &nodes)
            .await
            .unwrap(),
        ReplyOutcome::Sent
    );

    // The existing device reads the reply and lists the new device.
    let blobs = Libp2pNode::<ClassU>::connect(&addresses[EXISTING_DEVICE_NODE])
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap();
    let [reply] = blobs.as_slice() else {
        panic!("one reply expected, got {}", blobs.len());
    };
    let mut inbox = existing.inbox(Arc::new(SystemClock));
    let outcome = inbox.open_or_link(&account, reply).await.unwrap();
    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
    existing_linking
        .lock()
        .await
        .pending()
        .expect("a linking is pending")
        .confirm_safety_number();
    let mut node_directory = directory_of(&addresses[NEW_DEVICE_NODE]).await;
    existing_linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut node_directory,
            profile: &existing,
            account: &account,
            identity_doc: records.identity_doc(),
            identity_doc_bytes: identity_doc,
            held_device_list: records.kept_list(),
        })
        .await
        .unwrap()
        .expect("a held, confirmed reply");
    replicate_records(
        &existing,
        &account_id,
        &addresses[NEW_DEVICE_NODE],
        &addresses[1..],
    )
    .await;

    // The new device sees the listing and activates on the real keyring.
    let WaitEnd::Linked(linked) =
        tokio::time::timeout(Duration::from_secs(120), linking.wait(&Libp2pConnector))
            .await
            .expect("the wait ends")
            .unwrap()
    else {
        panic!("the verified listing lists the device");
    };
    assert_eq!(linked.device_id(), DeviceId::new(2).unwrap());
    let path = directory.join("new-device.db");
    let profile = tokio::task::block_in_place(|| drafter.activate(&linked, &path)).unwrap();
    assert_eq!(profile.key_protection().unwrap(), KeyProtection::OsKeychain);
    path
}

/// L-daemon: a linked device's profile is on T1 on a real keyring (the draft
/// root key re-wrapped at the activation, holder A5), one item for its name,
/// no attempt list left, and it reopens with the password and the factor after
/// a restart of the keyring.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the test daemons: just secret-service"]
async fn a_linked_profile_on_a_real_keyring_is_t1_and_reopens() {
    in_the_stage();
    let spawned: Vec<(NodeProcess, String)> = (0..2).map(|_| spawn_node()).collect();
    let addresses: Vec<String> = spawned.iter().map(|(_, address)| address.clone()).collect();
    let directory = tempfile::tempdir().unwrap();

    let path = link_a_new_device(directory.path(), &addresses).await;
    let name = name_on_disk(&path);
    control(&["stop-keyring"]);
    control(&["start-keyring"]);
    let reopened = tokio::task::block_in_place(|| open_as(&path, NEW_DEVICE_PASSWORD));

    assert_eq!(name.len(), NAME_LEN);
    assert!(name.starts_with(NAME_PREFIX));
    let (key_file, _) = KeyFiles::new(&path, &PlatformFiles)
        .unwrap()
        .read_for_unlock()
        .unwrap();
    assert_eq!(
        key_file.factor_kind(),
        T1_KIND,
        "the T1 wrap, not the draft's T2 wrap"
    );
    assert_eq!(
        items_of(&name).len(),
        1,
        "one item for the name of the link"
    );
    assert!(!sibling(&path, ".t1-attempts").exists());
    let reopened = reopened.expect("the linked profile reopens on T1");
    assert_eq!(reopened.device_id(), DeviceId::new(2).unwrap());
    drop(spawned);
}

fn open_as(database: &Path, password: &str) -> Result<Profile, ProfileError> {
    Profile::open(database, password.as_bytes())
}
