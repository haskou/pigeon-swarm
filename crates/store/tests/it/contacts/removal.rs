// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a contact: one transaction removes every record of the account and writes its
//! tombstone, leaves every other account whole, and rolls back to the state before it when any
//! step fails (ADR 0011 section 2.6.7, "The tombstone"). Real `SQLCipher` files; each family is
//! planted through the module that writes it, except the grant, which is planted by its documented
//! name. The bytes of the grant, the notices and the trust record are no real ones, because the
//! delete removes the rows without reading them.

use pigeon_core::history::row_id::RowId;
use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::attempt::Attempt;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_core::outbox::state::{Admission, CopyKind, DeliveryState, DropReason, Round, Trigger};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::contact_removal::delete_contact_in;
use pigeon_store::contacts::{held_account_of_claim, load, load_tombstone, replace};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};
use pigeon_store::outbox::{
    NewUnsentText, QueuedCopy, Route, SealedBlob, delivery_state, drop_for_deleted_contact_in,
    enqueue_in, finish_in, store_unsent_in,
};
use pigeon_store::{
    contact_device_notices, correspondents, grant_fanout, heard_from, history, public_profiles,
};

use super::support::{
    ALICE_SEED, BOB_SEED, Profile, account_of, contact, record_name, revoked_key, signed,
    with_revoked,
};
use crate::shared::plant_contact_row;

const NOW: u64 = 1_800_000_000;

/// Every family of records that names an account, by the prefix of its record names.
const FAMILIES: [&str; 15] = [
    "contact.v1.",
    "contact.tombstone.v1.",
    "contact.profile.v1.",
    "contact.device_notices.v1.",
    "correspondent.v1.",
    "heard-from.v1.",
    "trust.v1.",
    "kept-nodes.v1.",
    "grant.v1.",
    "linking.fanout.v1.",
    "history.v1.",
    "outbox.q.v1.",
    "outbox.s.v1.",
    "outbox.t.v1.",
    "outbox.u.v1.",
];

/// The device ids planted for each account.
const DEVICES: [u8; 2] = [1, 2];

type Rows = Vec<(String, Vec<u8>)>;

fn address_of(seed: &[u8], id: u8) -> SessionRecordAddress {
    let device = crate::shared::remote_device(seed, id, device_auth_public_key());
    SessionRecordAddress::of(&device).unwrap()
}

fn message_id(account_byte: u8, number: u8) -> MessageId {
    let mut bytes = [0xEE; 16];
    bytes[0] = account_byte;
    bytes[1] = number;
    MessageId::from_bytes(bytes)
}

fn copy(id: MessageId, attempt: Attempt) -> QueuedCopy {
    let route = Route::Mailbox { network: vec![1] };
    QueuedCopy::new(id, NOW, route, attempt, SealedBlob::for_tests(&[1, 2, 3])).unwrap()
}

/// The copies planted for one account: per device a control copy still queued and a text that a
/// node took.
struct Planted {
    account: AccountId,
    queued: Vec<(SessionRecordAddress, MessageId)>,
    awaiting: Vec<(SessionRecordAddress, MessageId)>,
}

/// Plants a row of every family for the account of `seed`: the contact (with a revoked key),
/// notices, a profile, a correspondent, the mark that it wrote, a trust record, kept nodes, a
/// grant, a fan-out record, a conversation, an unsent text and, per device, one queued control copy
/// and one text a node took.
fn plant(profile: &Profile, seed: &[u8], tag: u8) -> Planted {
    let database = &profile.database;
    let settings = OutboxSettings::default();
    let (account, pin) = account_of(seed);
    let held = with_revoked(
        contact(&pin, (2, b"doc v2"), (6, b"list v6")),
        &[revoked_key(3)],
    );
    replace(database, &account, None, &held).unwrap();
    let digits = hex::encode(account.as_bytes());
    let (mut queued, mut awaiting) = (Vec::new(), Vec::new());
    for device in DEVICES {
        let address = address_of(seed, device);
        let (control, text) = (message_id(tag, device), message_id(tag, device + 10));
        let first = Attempt::First { history_index: 0 };
        database
            .transaction(|transaction| {
                enqueue_in(
                    transaction,
                    &settings,
                    &address,
                    &copy(control, Attempt::Control),
                    Admission::Control,
                )?;
                enqueue_in(
                    transaction,
                    &settings,
                    &address,
                    &copy(text, first),
                    Admission::Message,
                )?;
                finish_in(
                    transaction,
                    &settings,
                    &address,
                    &text,
                    Trigger::NodeAccepted,
                    NOW,
                )
            })
            .unwrap();
        queued.push((address.clone(), control));
        awaiting.push((address, text));
    }
    contact_device_notices::plant_row_for_a_test(database, &account, b"notices").unwrap();
    public_profiles::replace_contact(database, &account, None, &signed(1, b"profile")).unwrap();
    correspondents::add_for_a_test(database, &account).unwrap();
    heard_from::plant_row_for_a_test(database, &account, &[1]).unwrap();
    correspondents::trust::plant_row_for_a_test(database, &account, &[1, 1, 0, 0]).unwrap();
    let grant = format!("grant.v1.{digits}.{}.7075626c6963", "01".repeat(32));
    pigeon_store::received_grants::plant_row_for_a_test(database, &grant, b"grant").unwrap();
    pigeon_store::kept_nodes::plant_row_for_a_test(database, &account, b"nodes").unwrap();
    database
        .transaction(|transaction| grant_fanout::add_pending_in(transaction, account.as_bytes()))
        .unwrap();
    database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &account,
                1,
                b"hello",
                &pigeon_store::history::SentRow::to_one_device(),
            )?;
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &account,
                2,
                b"again",
                &pigeon_store::history::SentRow::to_one_device(),
            )
        })
        .unwrap();
    let unsent = NewUnsentText {
        id: RowId::from_bytes([tag; 16]),
        time_ms: NOW * 1_000,
        network: &[1],
        text: b"not sent yet",
    };
    database
        .transaction(|transaction| store_unsent_in(transaction, &settings, &account, &unsent, None))
        .unwrap();
    Planted {
        account,
        queued,
        awaiting,
    }
}

/// Every row of every family whose name holds the account, with its value.
fn rows_of(database: &Database, account: &AccountId) -> Rows {
    let digits = hex::encode(account.as_bytes());
    FAMILIES
        .iter()
        .flat_map(|prefix| database.names_with_prefix(prefix).unwrap())
        .filter(|name| name.contains(&digits))
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

fn delete(database: &Database, account: &AccountId) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        delete_contact_in(transaction, &OutboxSettings::default(), account, NOW + 60)
    })
}

#[test]
fn a_deleted_contact_keeps_only_its_tombstone_and_the_other_contact_is_untouched() {
    let profile = Profile::new();
    let database = &profile.database;
    let (alice, bob) = (
        plant(&profile, ALICE_SEED, 0xA1),
        plant(&profile, BOB_SEED, 0xB2),
    );
    let bob_before = rows_of(database, &bob.account);
    for family in FAMILIES {
        let planted = bob_before.iter().any(|(name, _)| name.starts_with(family));
        let written_by_the_delete = family.contains("tombstone") || family.contains("outbox.t.");
        assert!(planted || written_by_the_delete, "a row of {family}");
    }

    delete(database, &alice.account).unwrap();

    // Only the tombstone and the finished records of the copies that ended are left.
    let left: Vec<String> = rows_of(database, &alice.account)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let tombstone = format!(
        "contact.tombstone.v1.{}",
        hex::encode(alice.account.as_bytes())
    );
    let finished: Vec<&String> = left
        .iter()
        .filter(|name| name.starts_with("outbox.t.v1."))
        .collect();
    assert_eq!(finished.len(), 4, "one finished record per copy: {left:?}");
    assert_eq!(left.len(), finished.len() + 1, "{left:?}");
    assert!(left.contains(&tombstone), "{left:?}");
    for (address, id) in alice.queued.iter().chain(&alice.awaiting) {
        assert_eq!(
            delivery_state(database, address, id).unwrap(),
            Some(DeliveryState::Dropped(DropReason::ContactGone))
        );
    }
    assert_eq!(rows_of(database, &bob.account), bob_before);
    for (address, id) in &bob.queued {
        assert_eq!(
            delivery_state(database, address, id).unwrap(),
            Some(DeliveryState::Queued(CopyKind::Control))
        );
    }
    for (address, id) in &bob.awaiting {
        assert_eq!(
            delivery_state(database, address, id).unwrap(),
            Some(DeliveryState::AwaitingAck(Round::First))
        );
    }
}

#[test]
fn the_deleted_account_is_no_contact_and_its_tombstone_keeps_the_floors_and_the_revoked_keys() {
    let profile = Profile::new();
    let database = &profile.database;
    let alice = plant(&profile, ALICE_SEED, 0xA1);
    let bob = plant(&profile, BOB_SEED, 0xB2);
    let revoked_before = load(database, &alice.account).unwrap().unwrap();

    delete(database, &alice.account).unwrap();

    assert!(load(database, &alice.account).unwrap().is_none());
    assert_eq!(
        held_account_of_claim(database, alice.account.as_bytes()).unwrap(),
        None
    );
    // The listing reads the names under `contact.v1.`: the tombstone is not one of them.
    let held: Vec<String> = database.names_with_prefix("contact.v1.").unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert!(held[0].ends_with(&hex::encode(bob.account.as_bytes())));
    let tombstone = load_tombstone(database, &alice.account).unwrap().unwrap();
    assert_eq!(tombstone.identity_doc_version(), 2);
    assert_eq!(tombstone.device_list_version(), 6);
    assert_eq!(tombstone.revoked_keys(), revoked_before.revoked_keys());
    assert!(load_tombstone(database, &bob.account).unwrap().is_none());
    let page = history::page(database, &alice.account, None, 10).unwrap();
    assert!(page.messages().is_empty());
}

#[test]
fn a_caller_that_fails_after_the_delete_finds_every_row_in_place() {
    let profile = Profile::new();
    let database = &profile.database;
    let alice = plant(&profile, ALICE_SEED, 0xA1);
    let before = rows_of(database, &alice.account);

    let outcome = database.transaction(|transaction| {
        delete_contact_in(transaction, &OutboxSettings::default(), &alice.account, NOW)?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(outcome, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(rows_of(database, &alice.account), before);
}

#[test]
fn an_account_that_is_no_contact_is_refused_with_a_typed_error_and_nothing_is_written() {
    let profile = Profile::new();
    let database = &profile.database;
    let (stranger, _) = account_of(BOB_SEED);
    // Records of other families under the account of a stranger stay: only a contact is deleted.
    correspondents::add_for_a_test(database, &stranger).unwrap();
    database
        .transaction(|transaction| {
            history::record_sent(
                transaction,
                &HistorySettings::default(),
                &stranger,
                1,
                b"kept",
                &pigeon_store::history::SentRow::to_one_device(),
            )
        })
        .unwrap();
    let before = rows_of(database, &stranger);

    let outcome = delete(database, &stranger);

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactUnknown))
    );
    assert_eq!(rows_of(database, &stranger), before);
}

#[test]
fn the_drop_counts_every_queued_copy_and_every_waiting_copy_of_the_account_and_no_other() {
    let profile = Profile::new();
    let database = &profile.database;
    let alice = plant(&profile, ALICE_SEED, 0xA1);
    plant(&profile, BOB_SEED, 0xB2);
    // A third queued copy, so the two counts differ and their sum is not their product.
    let settings = OutboxSettings::default();
    let (address, _) = &alice.queued[0];
    database
        .transaction(|transaction| {
            enqueue_in(
                transaction,
                &settings,
                address,
                &copy(message_id(0xA1, 40), Attempt::Control),
                Admission::Control,
            )
        })
        .unwrap();

    let dropped = database.transaction(|transaction| {
        drop_for_deleted_contact_in(
            transaction,
            &OutboxSettings::default(),
            &alice.account,
            NOW + 60,
        )
    });

    assert_eq!(dropped, Ok(3 + 2));
}

#[test]
fn a_second_delete_finds_only_the_tombstone_and_leaves_it_as_it_was() {
    let profile = Profile::new();
    let database = &profile.database;
    let alice = plant(&profile, ALICE_SEED, 0xA1);
    delete(database, &alice.account).unwrap();
    let before = rows_of(database, &alice.account);

    let outcome = delete(database, &alice.account);

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactUnknown))
    );
    assert_eq!(rows_of(database, &alice.account), before);
}

#[test]
fn a_contact_and_a_tombstone_of_one_account_are_a_damaged_profile_and_nothing_is_written() {
    let profile = Profile::new();
    let database = &profile.database;
    let alice = plant(&profile, ALICE_SEED, 0xA1);
    let record = record_name(&alice.account);
    let contact_before = database.get(&record).unwrap().unwrap().to_vec();
    delete(database, &alice.account).unwrap();
    // The contact record of before the delete is back beside the tombstone.
    plant_contact_row(database, &record, &contact_before);
    let before = rows_of(database, &alice.account);

    let outcome = delete(database, &alice.account);

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactTombstoneMalformed))
    );
    assert_eq!(rows_of(database, &alice.account), before);
}
