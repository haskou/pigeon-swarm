// SPDX-License-Identifier: AGPL-3.0-only
//! What an account still holds that has to go out, read from the names alone and after a reopen:
//! queued copies, kept texts, copies awaiting their acknowledgement, each alone and together, and
//! nothing for an account that holds none.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::StoredAddressKey;
use pigeon_store::contacts::{ContactRecord, SignedRecord, replace};
use pigeon_store::database::Database;
use pigeon_store::outbox::{ToSendKinds, accounts_to_send, queued_accounts};

use super::support::{
    NOW, SEED_A, SEED_B, SEED_C, account, address, awaiting_first, enqueue, id, keep, key,
    message_copy, pending_copy, settings,
};
use crate::shared::{Profile, plant_contact_row};

const NOTHING: Option<ToSendKinds> = None;

/// What the walk says of `account`, by the part of its name.
fn kinds_of(
    account: &AccountId,
    database: &pigeon_store::database::Database,
) -> Option<ToSendKinds> {
    let part = StoredAddressKey::account_part_of(account);
    queued_accounts(database)
        .unwrap()
        .kinds_by_part()
        .into_iter()
        .find(|(held, _)| *held == part)
        .map(|(_, kinds)| kinds)
}

fn only(queued: bool, kept: bool, awaiting: bool) -> ToSendKinds {
    ToSendKinds {
        queued,
        kept,
        awaiting,
    }
}

#[test]
fn an_account_with_no_row_holds_nothing_to_send() {
    let profile = Profile::new();

    assert_eq!(kinds_of(&account(SEED_A), &profile.database), NOTHING);
}

#[test]
fn each_kind_of_row_is_reported_alone_after_a_reopen() {
    let mut profile = Profile::new();
    let all = settings(|_| {});
    let (queued, kept, awaiting) = (
        address(SEED_A, 1, key()),
        address(SEED_A, 2, key()),
        address(SEED_B, 1, key()),
    );
    enqueue(
        &profile.database,
        &all,
        &queued,
        &message_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &kept,
        pending_copy(id(2, 0), NOW, 1),
    )
    .unwrap();
    awaiting_first(&profile.database, &all, &awaiting, id(3, 0), NOW + 1, 0);
    profile.restart();

    assert_eq!(
        kinds_of(&account(SEED_A), &profile.database),
        Some(only(true, true, false)),
        "a queued copy and a kept text of two devices of one account"
    );
    assert_eq!(
        kinds_of(&account(SEED_B), &profile.database),
        Some(only(false, false, true))
    );
}

#[test]
fn a_kept_text_alone_and_a_queued_copy_alone_are_each_reported() {
    let profile = Profile::new();
    let all = settings(|_| {});
    keep(
        &profile.database,
        &all,
        &address(SEED_A, 1, key()),
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    enqueue(
        &profile.database,
        &all,
        &address(SEED_B, 1, key()),
        &message_copy(id(2, 0), NOW, 0),
    )
    .unwrap();

    assert_eq!(
        kinds_of(&account(SEED_A), &profile.database),
        Some(only(false, true, false))
    );
    assert_eq!(
        kinds_of(&account(SEED_B), &profile.database),
        Some(only(true, false, false))
    );
}

/// Stores a contact of the account of `seed`: its real identity document, pinned to its own key.
fn store_contact(database: &Database, seed: &[u8]) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let account = *signer.keys().account_id();
    let record = ContactRecord::new(
        &account,
        signer.keys().identity_pq_public_key().clone(),
        SignedRecord::new(1, signer.identity_doc(1, Vec::new(), None).unwrap()).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    );
    replace(database, &account, None, &record).unwrap();
}

#[test]
fn the_contacts_to_send_are_the_stored_contacts_with_a_row_in_ascending_account_order() {
    let mut profile = Profile::new();
    let all = settings(|_| {});
    for seed in [SEED_A, SEED_B] {
        store_contact(&profile.database, seed);
    }
    // A third account holds rows and no contact row: nothing can be sent to it.
    enqueue(
        &profile.database,
        &all,
        &address(SEED_C, 1, key()),
        &message_copy(id(3, 0), NOW, 0),
    )
    .unwrap();
    keep(
        &profile.database,
        &all,
        &address(SEED_A, 1, key()),
        pending_copy(id(1, 0), NOW, 0),
    )
    .unwrap();
    awaiting_first(
        &profile.database,
        &all,
        &address(SEED_B, 1, key()),
        id(2, 0),
        NOW + 1,
        0,
    );
    profile.restart();

    let listed = accounts_to_send(&profile.database).unwrap();

    let mut expected = vec![
        (account(SEED_A), only(false, true, false)),
        (account(SEED_B), only(false, false, true)),
    ];
    expected.sort_by_key(|(account, _)| *account.as_bytes());
    assert_eq!(listed, expected);
}

#[test]
fn a_contact_row_that_does_not_read_back_leaves_its_account_out_and_the_others_listed() {
    let profile = Profile::new();
    let all = settings(|_| {});
    store_contact(&profile.database, SEED_A);
    let damaged = account(SEED_B);
    plant_contact_row(
        &profile.database,
        &format!(
            "contact.v1.{}",
            pigeon_crypto::hex::encode(damaged.as_bytes())
        ),
        b"not a contact",
    );
    for (number, seed) in [(1, SEED_A), (2, SEED_B)] {
        enqueue(
            &profile.database,
            &all,
            &address(seed, 1, key()),
            &message_copy(id(number, 0), NOW, 0),
        )
        .unwrap();
    }

    let listed = accounts_to_send(&profile.database).unwrap();

    assert_eq!(listed, vec![(account(SEED_A), only(true, false, false))]);
}
