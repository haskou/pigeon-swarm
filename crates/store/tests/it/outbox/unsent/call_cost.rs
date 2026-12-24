// SPDX-License-Identifier: AGPL-3.0-only
//! What a deletion, a send and the check before it read of the other unsent texts:
//! their names and their stored lengths, never a value.
//!
//! The oracle is the one of the call costs of the queue: a page of the value of a large text is
//! changed on disk after the open, so a statement that loads that value fails with
//! [`StoreError::ContainerAuthentication`]. The last step of the test reads the large text and
//! must fail, so the changed page is one of its pages.

use pigeon_core::outbox::state::Admission;
use pigeon_crypto::account::AccountId;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_sqlcipher::PAGE_SIZE;

use super::super::support::{SEED_A, SEED_B, SEED_C, account, address, key};
use super::{
    OutboxSettings, StoreError, accounts_with_unsent, delete, end, row, store, store_short,
    unsent_of_account, unsent_of_claim,
};
use crate::shared::Profile;
use pigeon_store::outbox::{check_room, check_room_but};

/// The short texts of each account.
const SHORT: u8 = 40;

fn pages(profile: &Profile) -> usize {
    usize::try_from(std::fs::metadata(&profile.path).unwrap().len()).unwrap() / PAGE_SIZE
}

/// The three accounts, each with the seed it has, in the order of their names.
fn in_name_order() -> Vec<(AccountId, &'static [u8])> {
    let mut accounts: Vec<_> = [SEED_A, SEED_B, SEED_C]
        .into_iter()
        .map(|seed| (account(seed), seed))
        .collect();
    accounts.sort_by_key(|(account, _)| *account.as_bytes());
    accounts
}

#[test]
fn a_deletion_and_the_check_before_a_send_read_no_value_of_another_unsent_text() {
    let profile = Profile::new();
    let database = &profile.database;
    let accounts = in_name_order();
    for (number, (account, _)) in (0..).zip(&accounts) {
        for low in 0..SHORT {
            store_short(database, account, row(number, low), "short");
        }
    }
    let large = &accounts[1].0;
    let before = pages(&profile);
    store(
        database,
        &OutboxSettings::default(),
        large,
        row(1, 200),
        &vec![b'x'; MAX_TEXT_BYTES],
        None,
    )
    .unwrap();
    let added = pages(&profile) - before;
    assert!(added >= 14, "the large text added {added} pages");
    let writer = profile.second_handle();
    let mut bytes = std::fs::read(&profile.path).unwrap();
    bytes[(before + added / 2) * PAGE_SIZE + 100] ^= 0x01;
    pigeon_test_support::files::write(&profile.path, &bytes).unwrap();
    writer
        .put("writer-row", b"a commit of another handle")
        .unwrap();

    let device = address(accounts[1].1, 1, key());
    let settings = OutboxSettings::default();
    check_room(database, &settings, &device, Admission::Message).unwrap();
    assert_eq!(accounts_with_unsent(database).unwrap().unreadable, 3);
    delete(database, row(0, 0)).unwrap();
    let sent = row(1, 5);
    check_room_but(
        database,
        &settings,
        &device,
        Admission::Message,
        Some(&sent),
    )
    .unwrap();
    let text = unsent_of_claim(database, large.as_bytes(), &sent).unwrap();
    assert_eq!(text.into_text().as_slice(), b"short");
    end(database, large, sent).unwrap();
    store_short(database, &accounts[2].0, row(2, 100), "one more");

    assert_eq!(
        unsent_of_account(database, large).err(),
        Some(StoreError::ContainerAuthentication),
        "the changed page belongs to the large text"
    );
}
