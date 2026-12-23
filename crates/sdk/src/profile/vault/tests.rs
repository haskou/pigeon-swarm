// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox keys of a device in the sealed store, on a real profile over a
//! `SQLCipher` file with real key generation; nothing is a double.

use std::fmt::Write as _;

use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_platform::clock::ManualClock;
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::OwnMailbox,
};

use super::fault_hook;
use crate::{
    Profile,
    identifiers::NetworkId,
    mailbox_vault::{FIRST_REGISTRATION_VERSION, MailboxVault as _, RegisteredAt as _},
};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &[u8] = b"mailbox vault test password";
const NODE: &str =
    "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
/// The prefix the store names a write key with.
const WRITE_KEY_PREFIX: &str = "mailbox.write-key.v1.";

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(1_700_000_000)
}

/// A profile that holds no mailbox, and the folder it lives in.
struct Bench {
    directory: tempfile::TempDir,
    profile: Profile,
}

impl Bench {
    fn new() -> Self {
        Self::of(SEED)
    }

    fn of(seed: &[u8; 64]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile = open(&directory, seed);
        Self { directory, profile }
    }

    fn restart(self) -> Self {
        let Self { directory, profile } = self;
        drop(profile);
        let profile = open(&directory, SEED);
        Self { directory, profile }
    }

    fn create(&self, name: &[u8]) -> OwnMailbox {
        self.profile.create(&network(name), &clock()).unwrap()
    }

    fn rotate(&self, mailbox: &OwnMailbox) -> OwnMailbox {
        self.profile.rotate(mailbox, &clock()).unwrap()
    }

    fn write_key_records(&self) -> Vec<String> {
        self.profile
            .database
            .names_with_prefix(WRITE_KEY_PREFIX)
            .unwrap()
    }
}

fn open(directory: &tempfile::TempDir, seed: &[u8; 64]) -> Profile {
    Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, seed).unwrap()
}

fn write_key(mailbox: &OwnMailbox) -> MailboxWritePublicKey {
    mailbox.write_key().public_key().unwrap()
}

/// The name an accepted registration is recorded under, spelled out here so a
/// test can plant a record the vault itself never writes.
fn registered_record_name(network: &[u8], node_address: &str) -> String {
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    };
    format!(
        "mailbox.registered.v1.{}.{}",
        hex(network),
        hex(&crate::scripted::peer_id_at(node_address).unwrap())
    )
}

#[test]
fn a_device_with_no_mailbox_in_a_network_loads_none() {
    let bench = Bench::new();

    assert!(bench.profile.load(&network(b"public")).unwrap().is_none());
}

#[test]
fn a_new_mailbox_starts_at_the_first_registration_version_with_its_two_keys() {
    let mailbox = Bench::new().create(b"public");

    assert_eq!(mailbox.registration_version(), FIRST_REGISTRATION_VERSION);
    assert_ne!(
        mailbox.mailbox_key().public_key().unwrap().serialize(),
        write_key(&mailbox).serialize(),
        "the mailbox key and the write key are two keys"
    );
}

#[test]
fn the_mailbox_key_is_not_the_device_authentication_key() {
    let bench = Bench::new();
    let device_key = bench.profile.signer().public_key().unwrap().serialize();

    let mailbox = bench.create(b"public");

    assert_ne!(mailbox.mailbox_public_key().serialize(), device_key);
    assert_ne!(write_key(&mailbox).serialize(), device_key);
}

#[test]
fn the_mailbox_survives_a_restart_with_the_same_keys() {
    let bench = Bench::new();
    let created = bench.create(b"public");

    let reopened = bench.restart();

    let loaded = reopened.profile.load(&network(b"public")).unwrap().unwrap();
    assert_eq!(loaded.mailbox_id(), created.mailbox_id());
    assert_eq!(write_key(&loaded), write_key(&created));
}

#[test]
fn creating_twice_for_one_network_returns_the_mailbox_that_exists() {
    let bench = Bench::new();
    let first = bench.create(b"public");

    let second = bench.create(b"public");

    assert_eq!(second.mailbox_id(), first.mailbox_id());
}

#[test]
fn two_devices_make_two_unrelated_mailboxes() {
    let a = Bench::new().create(b"public");
    let b = Bench::of(OTHER_SEED).create(b"public");

    assert_ne!(a.mailbox_id(), b.mailbox_id());
}

#[test]
fn a_rotation_moves_one_version_up_with_a_new_write_key_and_keeps_the_mailbox_key() {
    let bench = Bench::new();
    let before = bench.create(b"public");

    let after = bench.rotate(&before);

    assert_eq!(
        after.registration_version(),
        before.registration_version() + 1
    );
    assert_eq!(after.mailbox_id(), before.mailbox_id());
    assert_ne!(write_key(&after), write_key(&before));
}

#[test]
fn a_rotation_drops_the_superseded_write_key_from_the_store() {
    let bench = Bench::new();
    let before = bench.create(b"public");
    let first = bench.write_key_records();

    let after = bench.rotate(&before);

    let second = bench.write_key_records();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first, second, "the write key of version 1 is gone");
    let loaded = bench.profile.load(&network(b"public")).unwrap().unwrap();
    assert_eq!(write_key(&loaded), write_key(&after));
}

#[test]
fn a_rotation_of_a_mailbox_that_was_read_before_another_rotation_is_refused() {
    let bench = Bench::new();
    let stale = bench.create(b"public");
    bench.rotate(&stale);

    let result = bench.profile.rotate(&stale, &clock());

    assert!(matches!(
        result,
        Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged))
    ));
}

#[test]
fn nothing_is_recorded_as_registered_before_a_node_accepted_it() {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");

    assert_eq!(bench.profile.version_at(&mailbox, NODE).unwrap(), None);
}

#[test]
fn an_accepted_registration_is_recorded_for_that_node_only() {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");

    bench.profile.mark_at(&mailbox, NODE).unwrap();

    let recorded = |node| bench.profile.version_at(&mailbox, node).unwrap();
    assert_eq!(recorded(NODE), Some(1));
    assert_eq!(recorded(crate::test_profile_net::ADDRESS_TWO), None);
}

#[test]
fn a_rotation_removes_the_record_of_the_older_version_so_the_new_one_is_registered_again() {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");
    bench.profile.mark_at(&mailbox, NODE).unwrap();

    let rotated = bench.rotate(&mailbox);

    let recorded = || bench.profile.version_at(&rotated, NODE).unwrap();
    assert_eq!(
        recorded(),
        None,
        "the new version is not recorded until a node accepts it"
    );
    bench.profile.mark_at(&rotated, NODE).unwrap();
    assert_eq!(recorded(), Some(2));
}

#[test]
fn the_test_accessors_record_and_read_the_registration_of_the_profile() {
    let bench = Bench::new();
    let rotated = bench.rotate(&bench.create(b"public"));
    let read = || {
        bench
            .profile
            .registered_version_for_test(&rotated, NODE)
            .unwrap()
    };
    assert_eq!(read(), None);

    bench
        .profile
        .mark_registered_for_test(&rotated, NODE)
        .unwrap();

    assert_eq!(read(), Some(2));
    let recorded = bench.profile.version_at(&rotated, NODE).unwrap();
    assert_eq!(recorded, Some(2));
}

#[test]
fn a_record_of_another_network_is_not_read_for_this_one() {
    let bench = Bench::new();
    let public = bench.create(b"public");
    let private = bench.create(b"private");

    bench.profile.mark_at(&public, NODE).unwrap();

    assert_eq!(bench.profile.version_at(&private, NODE).unwrap(), None);
}

/// What the vault answers for the mailbox in `public` when its registration
/// record is `planted`.
fn answer_over_a_planted_record(planted: &[u8]) -> Result<Option<u64>, StoreError> {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");
    bench
        .profile
        .database
        .put(&registered_record_name(b"public", NODE), planted)
        .unwrap();
    bench.profile.version_at(&mailbox, NODE)
}

#[test]
fn a_record_that_names_another_mailbox_is_refused() {
    let mut planted = vec![1, 0xAA];
    planted.extend_from_slice(&[0xAA; 31]);
    planted.extend_from_slice(&1_u64.to_be_bytes());
    let address = crate::grant_node::node_of_address(NODE).unwrap();
    planted.push(u8::try_from(address.as_bytes().len()).unwrap());
    planted.extend_from_slice(address.as_bytes());

    assert_eq!(
        answer_over_a_planted_record(&planted),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    );
}

#[test]
fn a_record_of_the_wrong_length_is_refused() {
    assert_eq!(
        answer_over_a_planted_record(&[1, 2, 3]),
        Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
    );
}

#[test]
fn a_record_written_by_the_vault_has_the_documented_name() {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");

    bench.profile.mark_at(&mailbox, NODE).unwrap();

    let stored = bench
        .profile
        .database
        .get(&registered_record_name(b"public", NODE))
        .unwrap()
        .expect("the record is under its documented name");
    let address = crate::grant_node::node_of_address(NODE).unwrap();
    let address = address.as_bytes();
    assert_eq!(stored[0], 1, "format byte");
    assert_eq!(&stored[1..33], mailbox.mailbox_id().as_bytes());
    assert_eq!(&stored[33..41], &1_u64.to_be_bytes());
    assert_eq!(usize::from(stored[41]), address.len());
    assert_eq!(&stored[42..], address);
}

/// The last write of a rotation is who is still to be told, so a failure there
/// must undo the version and the write key too.
#[test]
fn a_rotation_whose_last_write_fails_keeps_the_old_version_and_arms_nobody() {
    let bench = Bench::new();
    let mailbox = bench.create(b"public");
    let before = bench.write_key_records();
    let armed = || bench.profile.pending_fanouts().unwrap().records.len();
    let fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));

    let failed = bench.profile.rotate(&mailbox, &clock());

    assert!(matches!(failed, Err(StoreError::BackendFault(None))));
    drop(fault);
    let kept = bench.profile.load(&network(b"public")).unwrap().unwrap();
    assert_eq!(kept.registration_version(), FIRST_REGISTRATION_VERSION);
    assert_eq!(bench.write_key_records(), before);
    assert_eq!(armed(), 0);

    bench.rotate(&kept);
    assert_eq!(armed(), 1, "the own account, for its other devices");
}
