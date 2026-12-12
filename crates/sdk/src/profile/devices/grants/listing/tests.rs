// SPDX-License-Identifier: AGPL-3.0-only
//! The received grants of a real profile: a `SQLCipher` file in a
//! temporary directory, Argon2id at its production cost, real write keys sealed
//! under the root key. A restart is the profile dropped and opened again.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::{fmt::Write as _, path::PathBuf};

use pigeon_crypto::{
    mailbox_write_key::MailboxWritePublicKey,
    write_grant::{GrantNode, ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    error::{MailboxError, StoreError},
    received_grants::SenderDeviceAddress,
};

use super::{StoredGrant, open_probe};
use crate::test_network::network;
use crate::{
    error::StoreCause,
    linking::{
        CarriedGrant, GrantSender, plan_grants,
        test_support::{
            fresh_scalar, grant_record, provisioned_payload, public_half_of,
            received_write_grant_of,
        },
    },
    profile::{Profile, ProfileError},
};

const SEED: &[u8] = pigeon_crypto::mothers::provisioning_b();
const PASSWORD: &str = "received grants test password";
/// Payload bytes enough for the two grants of the planner test (an entry is 64
/// sender bytes and at most 585 of grant record).
const ROOM_FOR_TWO_GRANTS: usize = 2 * (64 + 585);

/// A profile file that can be opened again.
struct Disk {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl Disk {
    fn new() -> (Self, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let disk = Self {
            _directory: directory,
            path,
        };
        let profile = disk.open();
        (disk, profile)
    }

    /// Opens the profile from its file: a start of the application.
    fn open(&self) -> Profile {
        Profile::open_or_create(&self.path, PASSWORD.as_bytes(), SEED).unwrap()
    }
}

/// A sealed row names its sender, network and node and holds no key: naming
/// every field with no `..` makes a field added later fail to compile until it
/// is classified, so no received key can ride in a planner item.
const _: fn(StoredGrant) -> (SenderDeviceAddress, NetworkId, GrantNode) =
    |StoredGrant {
         address,
         network,
         node,
     }| (address, network, node);

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn sender_address(sender_byte: u8) -> SenderDeviceAddress {
    SenderDeviceAddress::parse(&format!("{}.{}", hex(sender_byte), hex(sender_byte ^ 0xFF)))
        .unwrap()
}

/// What a test stored, to compare with what the profile lists.
struct Held {
    sender_byte: u8,
    network: NetworkId,
    mailbox: MailboxId,
    version: u64,
    write_public: MailboxWritePublicKey,
}

/// Stores a grant from `sender_byte`'s device for `network_name` in `profile`
/// the way the session layer will: through the store, sealed under the root key.
fn hold(profile: &Profile, sender_byte: u8, network_name: &[u8], version: u64) -> Held {
    let key = fresh_scalar();
    let mailbox = MailboxId::new([sender_byte; 32]);
    let grant = received_write_grant_of(network_name, &mailbox, &key, version);
    profile
        .vault
        .store_received_grant(&profile.database, &sender_address(sender_byte), &grant)
        .unwrap();
    Held {
        sender_byte,
        network: network(network_name),
        mailbox,
        version,
        write_public: public_half_of(&key),
    }
}

/// What a test reads of the grant behind a listed row: its mailbox, version and
/// public half of the key. The key is opened for the read and dropped after it.
fn read_of(profile: &Profile, carried: &CarriedGrant) -> (MailboxId, u64, MailboxWritePublicKey) {
    let row = carried.stored_row().expect("the store lists sealed rows");
    profile
        .with_received_grant(row, |grant| {
            (
                *grant.mailbox_id(),
                grant.registration_version(),
                grant.write_key().public_key().unwrap(),
            )
        })
        .unwrap()
}

/// Opens every listed row, as the writer of the payload does one by one.
fn open_every_row(profile: &Profile) -> Result<(), ProfileError> {
    for carried in profile.received_grants()? {
        let row = carried.stored_row().expect("the store lists sealed rows");
        profile.with_received_grant(row, |_| ())?;
    }
    Ok(())
}

fn assert_lists(profile: &Profile, listed: &[CarriedGrant], expected: &[Held]) {
    assert_eq!(listed.len(), expected.len());
    for held in expected {
        let found = listed
            .iter()
            .find(|carried| {
                carried.sender().account_id() == &[held.sender_byte; 32]
                    && carried.network_id() == SdkNetworkId::from_proto(held.network.clone())
            })
            .expect("the held grant is listed");
        assert_eq!(
            found.sender().device_key_hash(),
            &[held.sender_byte ^ 0xFF; 32]
        );
        let (mailbox, version, write_public) = read_of(profile, found);
        assert_eq!(mailbox, held.mailbox);
        assert_eq!(version, held.version);
        assert_eq!(write_public, held.write_public);
    }
}

#[test]
fn a_profile_without_grants_lists_none() {
    let (_disk, profile) = Disk::new();

    assert!(profile.received_grants().unwrap().is_empty());
}

#[test]
fn every_grant_the_profile_holds_is_listed_with_its_sender_network_mailbox_version_and_key() {
    let (_disk, profile) = Disk::new();
    let held = [
        hold(&profile, 3, b"public", 1),
        hold(&profile, 1, b"private-a", 4),
        hold(&profile, 1, b"private-b", 2),
    ];

    assert_lists(&profile, &profile.received_grants().unwrap(), &held);
}

#[test]
fn the_test_accessor_gives_the_held_grant_with_the_address_of_its_sender() {
    let (_disk, profile) = Disk::new();
    let held = hold(&profile, 3, b"public", 4);

    let read = profile.received_grants_for_test().unwrap();

    let [(sender, grant)] = read.as_slice() else {
        panic!("one grant is held, {} are read", read.len());
    };
    assert_eq!(sender, &sender_address(3));
    assert_eq!(grant.mailbox_id(), &held.mailbox);
    assert_eq!(grant.registration_version(), 4);
}

#[test]
fn the_listed_grants_are_the_same_after_a_restart() {
    let (disk, profile) = Disk::new();
    let held = [
        hold(&profile, 2, b"public", 1),
        hold(&profile, 5, b"public", 3),
    ];
    drop(profile);

    let reopened = disk.open();
    assert_lists(&reopened, &reopened.received_grants().unwrap(), &held);
}

#[test]
fn a_grant_replaced_by_a_higher_version_is_listed_once_at_that_version() {
    let (_disk, profile) = Disk::new();
    let first = hold(&profile, 7, b"public", 1);
    // A rotation keeps the mailbox and raises the version (ADR 0021 section 2.6).
    let key = fresh_scalar();
    let rotated = received_write_grant_of(b"public", &first.mailbox, &key, 2);
    profile
        .vault
        .store_received_grant(&profile.database, &sender_address(7), &rotated)
        .unwrap();

    let listed = profile.received_grants().unwrap();

    assert_lists(
        &profile,
        &listed,
        &[Held {
            version: 2,
            write_public: public_half_of(&key),
            ..first
        }],
    );
}

#[test]
fn a_record_that_is_not_a_grant_fails_the_listing_and_is_not_skipped() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 1, b"public", 1);
    assert!(
        profile
            .database
            .put_if_absent("grant.v1.not-an-address.7075626c6963", &[0; 135])
            .unwrap()
    );

    let error = profile.received_grants().err().unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantMalformed
        )))
    ));
}

/// The name the store keeps the grant of `sender_byte` for `network_name` under
/// (`pigeon_store::received_grants`, "Record name and layout").
fn record_name(sender_byte: u8, network_name: &[u8]) -> String {
    let network_hex = network_name.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    });
    format!(
        "grant.v1.{}.{network_hex}",
        sender_address(sender_byte).as_str()
    )
}

#[test]
fn a_well_named_record_with_a_body_that_is_not_a_grant_fails_the_listing_and_is_not_skipped() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 1, b"public", 1);
    assert!(
        profile
            .database
            .put_if_absent(&record_name(2, b"other"), &[0; 7])
            .unwrap()
    );

    // The listing reads the public fields of every record, so the body fails it
    // before any key is opened.
    open_probe::reset();
    let error = profile.received_grants().err().unwrap();
    assert_eq!(open_probe::read(), (0, 0, 0), "the listing opened no key");

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantMalformed
        )))
    ));
}

#[test]
fn a_grant_whose_sealed_key_was_edited_fails_its_open_as_a_key_that_does_not_open() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 1, b"public", 1);
    let name = record_name(1, b"public");
    let stored = profile.database.get(&name).unwrap().unwrap();
    let mut edited = stored.to_vec();
    // The sealed key is the last field of the record but the node: a length byte and the node of
    // `node_for_tests(1)`, which `hold` grants name.
    let last = edited.len() - 2 - crate::grant_node::node_for_tests(1).as_bytes().len();
    edited[last] ^= 0x01;
    assert!(
        profile
            .database
            .replace_if(&name, &stored, &edited)
            .unwrap()
    );

    let error = open_every_row(&profile).err().unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::Mailbox(
            MailboxError::MailboxKeyDoesNotOpen
        )))
    ));
}

#[test]
fn the_listed_grants_are_what_the_provisioning_planner_takes_and_it_orders_them() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 9, b"public", 1);
    hold(&profile, 2, b"private", 5);

    let listed: Vec<CarriedGrant> = profile.received_grants().unwrap();
    let nobody = GrantSender::from_parts([0xEE; 32], [0xEE; 32]);
    let networks: Vec<SdkNetworkId> = listed.iter().map(CarriedGrant::network_id).collect();
    let plan = plan_grants(listed, Vec::new(), &nobody, ROOM_FOR_TWO_GRANTS, &networks).unwrap();

    assert_eq!(
        (plan.in_message.len(), plan.overflow.len(), plan.total),
        (2, 0, 2)
    );
    let senders: Vec<u8> = plan
        .in_message
        .iter()
        .map(|carried| carried.sender().account_id()[0])
        .collect();
    assert_eq!(senders, vec![2, 9]);
}

/// Case A1, the pass control of the provisioning path: a key this
/// account received, sealed in the store of the existing device and opened at
/// its append, goes through the planner and a real session and arrives as the
/// very record it was read from. No own-key type stands anywhere on that path.
#[test]
fn a_key_loaded_from_the_store_is_provisioned_as_the_record_it_was_read_from() {
    let mailbox = MailboxId::new([0x41; 32]);
    let record = grant_record(b"public", &mailbox, &fresh_scalar(), 7);

    let payload = provisioned_payload(|profile| {
        profile
            .vault
            .store_received_grant(
                &profile.database,
                &sender_address(0x41),
                &WriteGrant::parse(&record).unwrap(),
            )
            .unwrap();
        profile.received_grants().unwrap()
    });

    // A byte compare only: an assert_eq on these would print the scalar.
    assert!(
        payload
            .windows(record.len())
            .any(|window| window == record.as_slice()),
        "the record did not cross the session unchanged"
    );
}

/// ADR 0025 section 2.8.6 and ADR 0001 section 2.7.1 rule 11: the received
/// grants take one locked page at a time. The probe counts the received keys
/// alive at once over a whole provisioning of three received grants: the
/// planner opens none, the writer opens each at its append and drops it before
/// the next.
#[test]
fn a_provisioning_of_three_received_grants_holds_one_received_key_at_a_time() {
    open_probe::reset();

    let _sealed = provisioned_payload(|profile| {
        for sender_byte in 1..=3 {
            hold(profile, sender_byte, b"public", 1);
        }
        let listed = profile.received_grants().unwrap();
        assert_eq!(open_probe::read(), (0, 0, 0), "the listing opens no key");
        listed
    });

    assert_eq!(
        open_probe::read(),
        (0, 1, 3),
        "(alive now, most alive at once, opened): one key at a time, each opened once"
    );
}

/// The planner sizes a sealed row from its public fields; the record the row
/// opens to takes exactly those bytes, so the frame the plan sized is the frame
/// the writer fills.
#[test]
fn the_entry_of_a_sealed_row_takes_the_bytes_of_the_record_it_opens_to() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 1, b"public", 1);
    hold(&profile, 2, &[b'n'; 255], 1);

    for carried in profile.received_grants().unwrap() {
        let row = carried.stored_row().unwrap();
        let record_len = profile
            .with_received_grant(row, ReceivedWriteGrant::encoded_len)
            .unwrap();
        assert_eq!(carried.entry_len(), 64 + record_len);
    }
}

/// The overflow stays sealed: the planner splits the rows by their public
/// fields and opens none, and the grants that do not fit are rows still.
#[test]
fn the_planner_opens_no_key_and_the_overflow_stays_a_sealed_row() {
    let (_disk, profile) = Disk::new();
    for sender_byte in 1..=3 {
        hold(&profile, sender_byte, b"public", 1);
    }
    open_probe::reset();
    let listed = profile.received_grants().unwrap();
    let networks: Vec<SdkNetworkId> = listed.iter().map(CarriedGrant::network_id).collect();
    let nobody = GrantSender::from_parts([0xEE; 32], [0xEE; 32]);

    // Room for one entry (64 sender bytes and the record), not two.
    let entry = listed[0].entry_len();
    let plan = plan_grants(listed, Vec::new(), &nobody, entry + entry - 1, &networks).unwrap();

    assert_eq!(
        (plan.in_message.len(), plan.overflow.len(), plan.total),
        (1, 2, 3)
    );
    assert!(
        plan.overflow
            .iter()
            .all(|carried| carried.stored_row().is_some()),
        "the overflow holds sealed rows"
    );
    assert_eq!(open_probe::read(), (0, 0, 0), "the plan opened no key");
}

/// A row that an own-device sync removed after it was listed fails its open
/// and the send, never a payload with fewer entries than it counted.
#[test]
fn a_row_removed_after_the_listing_fails_its_open() {
    let (_disk, profile) = Disk::new();
    hold(&profile, 1, b"public", 1);
    let listed = profile.received_grants().unwrap();
    profile.database.delete(&record_name(1, b"public")).unwrap();
    let row = listed[0].stored_row().unwrap();

    let error = profile.with_received_grant(row, |_| ()).err().unwrap();

    assert!(matches!(
        error,
        ProfileError::Store(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantMalformed
        )))
    ));
}
