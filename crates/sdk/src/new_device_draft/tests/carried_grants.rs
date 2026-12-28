// SPDX-License-Identifier: AGPL-3.0-only
//! The grants the provisioning carried are stored by the activation, with the
//! accept rules of ADR 0021 section 2.5 and ADR 0025 section 2.8.3: a network
//! the account's `IdentityDoc` does not list refuses the whole set before
//! anything is written, and the store rules 1 to 5 decide each grant, in the
//! one transaction that builds the profile. Real keys, a real `SQLCipher`
//! file, the production Argon2id.

use crate::identifiers::NetworkId as SdkNetworkId;
use pigeon_core::linking::payload::{CarriedSender, ReceivedCarriedGrant};
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::{
    database::Database,
    error::{MailboxError, StoreError},
};

use super::{
    activation::{
        DEVICE, INITIATOR, LISTED_VERSION, activate_facts, database_path, device, key_file_path,
        listed, names, still_holds_everything,
    },
    drafted, network, seed,
};
use crate::{
    error::StoreCause,
    linking::{
        GrantSender,
        test_support::{fresh_scalar, public_half_of, received_write_grant_of},
    },
    new_device_draft::{ActivationError, carried, secrets::locked},
    profile::{
        GrantsPending, Profile,
        activation_records::{ActivationRecords, LISTED_RECORD, OVERFLOW_RECORD},
    },
};

pub(super) fn sender(byte: u8) -> GrantSender {
    GrantSender::from_parts([byte; 32], [byte ^ 0xFF; 32])
}

pub(super) fn write_key() -> [u8; 32] {
    fresh_scalar()
}

/// A grant of `sender_byte`'s device for the mailbox `[mailbox_byte; 32]` of
/// `network_name`, at `version`, with `key`.
pub(super) fn carried(
    sender_byte: u8,
    network_name: &[u8],
    mailbox_byte: u8,
    version: u64,
    key: &[u8; 32],
) -> ReceivedCarriedGrant {
    ReceivedCarriedGrant::new(
        CarriedSender::from_parts([sender_byte; 32], [sender_byte ^ 0xFF; 32]),
        received_write_grant_of(
            network_name,
            &MailboxId::new([mailbox_byte; 32]),
            key,
            version,
        ),
    )
}

pub(super) fn networks(names: &[&[u8]]) -> Vec<NetworkId> {
    names.iter().map(|name| network(name)).collect()
}

/// Activates a fresh draft with `grants` over an account that lists
/// `account_networks`; the directory keeps the files of the outcome.
pub(super) fn activate_carrying(
    grants: &[ReceivedCarriedGrant],
    account_networks: &[NetworkId],
) -> (tempfile::TempDir, Result<Profile, ActivationError>) {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = grants;
    facts.networks = account_networks;
    let outcome = activate_facts(&draft, &facts, &database_path(&directory));
    (directory, outcome)
}

#[test]
fn activation_stores_every_carried_grant_under_its_sender_and_network() {
    let key_public = write_key();
    let key_private = write_key();
    let grants = [
        carried(1, b"private", 0x11, 3, &key_private),
        carried(2, b"public", 0x22, 1, &key_public),
    ];

    let (_directory, outcome) = activate_carrying(&grants, &networks(&[b"public", b"private"]));

    let held = outcome.unwrap().opened_received_grants().unwrap();
    assert_eq!(held.len(), 2);
    let public = held
        .iter()
        .find(|grant| grant.network_id() == SdkNetworkId::from_proto(network(b"public")))
        .expect("the public grant is stored");
    assert_eq!(public.sender(), &sender(2));
    assert_eq!(
        public.received_grant().unwrap().mailbox_id(),
        &MailboxId::new([0x22; 32])
    );
    assert_eq!(public.received_grant().unwrap().registration_version(), 1);
    assert_eq!(
        public
            .received_grant()
            .unwrap()
            .write_key()
            .public_key()
            .unwrap(),
        public_half_of(&key_public)
    );
    let private = held
        .iter()
        .find(|grant| grant.network_id() == SdkNetworkId::from_proto(network(b"private")))
        .expect("the private grant is stored");
    assert_eq!(private.sender(), &sender(1));
    assert_eq!(private.received_grant().unwrap().registration_version(), 3);
}

#[test]
fn a_provisioning_without_grants_stores_none() {
    let (_directory, outcome) = activate_carrying(&[], &networks(&[b"public"]));

    assert!(outcome.unwrap().received_grants().unwrap().is_empty());
}

#[test]
fn a_grant_of_a_network_the_account_does_not_list_refuses_the_activation_before_anything_is_written()
 {
    let key = write_key();
    let grants = [
        carried(1, b"public", 0x11, 1, &key),
        carried(2, b"elsewhere", 0x22, 1, &key),
    ];
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = &grants;
    let account_networks = networks(&[b"public", b"private"]);
    facts.networks = &account_networks;

    let outcome = activate_facts(&draft, &facts, &database_path(&directory));

    assert!(matches!(
        outcome,
        Err(ActivationError::GrantNetworkNotListed)
    ));
    assert_eq!(names(&directory), Vec::<String>::new(), "nothing on disk");
    assert!(still_holds_everything(&draft), "the draft is intact");
}

#[test]
fn a_grant_of_another_network_is_refused_whatever_its_place_in_the_set() {
    // The unlisted grant comes first here and second in the test before.
    let key = write_key();
    let grants = [
        carried(1, b"other", 0x11, 1, &key),
        carried(2, b"public", 0x22, 1, &key),
    ];

    let (directory, outcome) = activate_carrying(&grants, &networks(&[b"public"]));

    assert!(matches!(
        outcome,
        Err(ActivationError::GrantNetworkNotListed)
    ));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_grant_for_a_pair_that_the_store_refuses_rolls_the_whole_activation_back() {
    // Store rule 2 (ADR 0021 section 2.5): another mailbox for the same
    // (sender, network). The canonical payload cannot carry it; the store still
    // refuses it, and the profile is not made.
    let key = write_key();
    let grants = [
        carried(1, b"public", 0x11, 1, &key),
        carried(1, b"public", 0x99, 2, &key),
    ];
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = &grants;
    let account_networks = networks(&[b"public"]);
    facts.networks = &account_networks;
    let database = database_path(&directory);

    let outcome = activate_facts(&draft, &facts, &database);

    assert!(matches!(
        outcome,
        Err(ActivationError::Step(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged
        ))))
    ));
    assert!(!database.exists());
    assert!(!key_file_path(&database).exists());
    assert!(still_holds_everything(&draft), "the draft is intact");
}

/// A carried grant of `sender_byte`'s device whose node field is `node`, laid out by hand as
/// ADR 0021 section 2.5.3 gives the record: version, network, mailbox, write key, registration
/// version, then the length byte and the bytes of the node.
fn carried_naming_node(sender_byte: u8, node: &[u8]) -> ReceivedCarriedGrant {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[0x11; 32]);
    record.extend_from_slice(&write_key());
    record.extend_from_slice(&1_u64.to_be_bytes());
    record.push(u8::try_from(node.len()).unwrap());
    record.extend_from_slice(node);
    ReceivedCarriedGrant::new(
        CarriedSender::from_parts([sender_byte; 32], [sender_byte ^ 0xFF; 32]),
        WriteGrant::parse(&record).expect("a record the crypto layer takes"),
    )
}

#[test]
fn a_carried_grant_whose_node_is_not_a_canonical_address_refuses_the_whole_activation() {
    // The sibling that carries it is trusted, so the activation refuses instead of dropping the
    // one grant (ADR 0021 section 2.16.1, item 3). The crypto layer takes any 1 to 255 bytes.
    let grants = [
        carried(1, b"public", 0x22, 1, &write_key()),
        carried_naming_node(2, b"not a node address"),
    ];
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = &grants;
    let account_networks = networks(&[b"public"]);
    facts.networks = &account_networks;
    let database = database_path(&directory);

    let outcome = activate_facts(&draft, &facts, &database);

    assert!(matches!(
        outcome,
        Err(ActivationError::Step(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantMalformed
        ))))
    ));
    assert!(
        !database.exists(),
        "nothing is stored, the grant before it included"
    );
    assert!(!key_file_path(&database).exists());
    assert!(still_holds_everything(&draft), "the draft is intact");
}

#[test]
fn a_second_grant_of_a_lower_version_is_ignored_and_a_higher_one_replaces() {
    // Store rules 3 and 5 on one (sender, network).
    let low = write_key();
    let high = write_key();
    let grants = [
        carried(1, b"public", 0x11, 5, &high),
        carried(1, b"public", 0x11, 4, &low),
    ];
    let (_directory, outcome) = activate_carrying(&grants, &networks(&[b"public"]));
    let held = outcome.unwrap().opened_received_grants().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].received_grant().unwrap().registration_version(), 5);
    assert_eq!(
        held[0]
            .received_grant()
            .unwrap()
            .write_key()
            .public_key()
            .unwrap(),
        public_half_of(&high)
    );

    let grants = [
        carried(1, b"public", 0x11, 4, &low),
        carried(1, b"public", 0x11, 5, &high),
    ];
    let (_directory, outcome) = activate_carrying(&grants, &networks(&[b"public"]));
    let held = outcome.unwrap().opened_received_grants().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].received_grant().unwrap().registration_version(), 5);
}

#[test]
fn the_same_version_with_another_write_key_is_refused() {
    // Store rule 4.
    let first = write_key();
    let second = write_key();
    let grants = [
        carried(1, b"public", 0x11, 2, &first),
        carried(1, b"public", 0x11, 2, &second),
    ];

    let (directory, outcome) = activate_carrying(&grants, &networks(&[b"public"]));

    assert!(matches!(
        outcome,
        Err(ActivationError::Step(StoreCause(StoreError::Mailbox(
            MailboxError::ReceivedGrantConflict
        ))))
    ));
    assert_eq!(names(&directory), Vec::<String>::new());
}

// ---- the overflow record (ADR 0025 section 2.8.6, "Counting") ----

/// Activates a fresh draft that carries `grants` out of `total` the account
/// holds.
fn activate_announcing(
    grants: &[ReceivedCarriedGrant],
    total: u32,
) -> (tempfile::TempDir, Result<Profile, ActivationError>) {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let mut facts = listed(&draft, &seed, device(DEVICE));
    facts.grants = grants;
    let account_networks = networks(&[b"public"]);
    facts.networks = &account_networks;
    facts.total_grants = total;
    let outcome = activate_facts(&draft, &facts, &database_path(&directory));
    (directory, outcome)
}

fn public_grants(count: u8) -> Vec<ReceivedCarriedGrant> {
    let key = write_key();
    (1..=count)
        .map(|byte| carried(byte, b"public", 0x10 + byte, 1, &key))
        .collect()
}

#[test]
fn more_announced_than_carried_writes_the_overflow_record_and_the_profile_reports_grants_pending() {
    let (_directory, outcome) = activate_announcing(&public_grants(2), 5);

    let profile = outcome.unwrap();

    assert_eq!(
        profile.grants_pending().unwrap(),
        GrantsPending::Arriving {
            received: 0,
            expected: 3
        }
    );
    let mut expected_record = vec![1];
    expected_record.extend_from_slice(&INITIATOR);
    expected_record.extend_from_slice(&3_u32.to_be_bytes());
    expected_record.extend_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        profile.stored_record(OVERFLOW_RECORD),
        Some(expected_record),
        "the 41 bytes of ADR 0025 section 2.8.6"
    );
    assert_eq!(
        profile.received_grants().unwrap().len(),
        2,
        "the carried grants are stored as before"
    );
}

#[test]
fn a_provisioning_that_carried_no_grant_of_many_announced_is_pending_for_all_of_them() {
    let (_directory, outcome) = activate_announcing(&[], 7);

    assert_eq!(
        outcome.unwrap().grants_pending().unwrap(),
        GrantsPending::Arriving {
            received: 0,
            expected: 7
        }
    );
}

#[test]
fn as_many_carried_as_announced_writes_no_overflow_record_and_nothing_is_pending() {
    let (_directory, outcome) = activate_announcing(&public_grants(2), 2);

    let profile = outcome.unwrap();

    assert_eq!(profile.grants_pending().unwrap(), GrantsPending::Complete);
    assert_eq!(profile.stored_record(OVERFLOW_RECORD), None);
}

#[test]
fn the_activation_stores_the_version_of_the_listing_that_listed_the_device() {
    let (_directory, outcome) = activate_announcing(&[], 0);

    let profile = outcome.unwrap();

    assert_eq!(
        profile.listing_seen_at_activation().unwrap(),
        Some(LISTED_VERSION)
    );
}

/// A staging database with the keys of a draft, and the draft kept alive.
pub(super) fn staging_database(directory: &tempfile::TempDir) -> (Database, super::Drafted) {
    let draft = drafted();
    let database = {
        let secrets = locked(&draft.items);
        crate::test_files::create_database(
            &directory.path().join("staging.db"),
            secrets.database_key.as_ref().unwrap(),
        )
        .unwrap()
    };
    (database, draft)
}

pub(super) fn grant_records(database: &Database) -> Vec<String> {
    database.names_with_prefix("grant.v1.").unwrap()
}

#[test]
fn a_grant_the_store_refuses_rolls_the_overflow_and_listing_records_back() {
    // Store rule 2 again: another mailbox for the same (sender, network).
    let key = write_key();
    let grants = [
        carried(1, b"public", 0x11, 1, &key),
        carried(1, b"public", 0x99, 2, &key),
    ];
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    let outcome = carried::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &[],
        &records,
    );

    assert_eq!(
        outcome,
        Err(StoreError::Mailbox(
            MailboxError::ReceivedGrantMailboxChanged
        ))
    );
    assert!(database.get(OVERFLOW_RECORD).unwrap().is_none());
    assert!(database.get(LISTED_RECORD).unwrap().is_none());
    assert_eq!(grant_records(&database), Vec::<String>::new());
}

#[test]
fn a_record_that_cannot_be_written_rolls_the_grants_back() {
    // The database already holds the overflow record, so the write of the
    // activation's own record fails; none of the grants may be left behind.
    let grants = public_grants(2);
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    database.put(OVERFLOW_RECORD, b"not ours").unwrap();
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    let outcome = carried::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &[],
        &records,
    );

    assert_eq!(outcome, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(
        grant_records(&database),
        Vec::<String>::new(),
        "no grant was stored"
    );
    assert!(
        database.get(LISTED_RECORD).unwrap().is_none(),
        "the listing record, written before the failing one, is rolled back"
    );
    assert_eq!(
        &*database.get(OVERFLOW_RECORD).unwrap().unwrap(),
        b"not ours",
        "the record that was there is untouched"
    );
}

#[test]
fn the_records_and_the_grants_are_stored_together_when_nothing_fails() {
    let grants = public_grants(2);
    let directory = tempfile::tempdir().unwrap();
    let (database, draft) = staging_database(&directory);
    let records = ActivationRecords::of(LISTED_VERSION, INITIATOR, 9, grants.len());
    let secrets = locked(&draft.items);

    carried::store(
        &database,
        secrets.root_key().unwrap(),
        &grants,
        &[],
        &records,
    )
    .unwrap();

    assert_eq!(grant_records(&database).len(), 2);
    assert!(database.get(LISTED_RECORD).unwrap().is_some());
    assert_eq!(database.get(OVERFLOW_RECORD).unwrap().unwrap().len(), 41);
}
