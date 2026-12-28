// SPDX-License-Identifier: AGPL-3.0-only
//! The key checks of a page of conversations (ADR 0028 section 2.10): a row reads the account of
//! its contact and none of its device keys, so a contact that revoked 1 024 keys costs the page
//! the one check of its identity key. Counted by the canonical key checks.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::work_count;
use pigeon_store::contacts::{MAX_REVOKED_KEYS, RevokedKey, load, replace};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};
use pigeon_store::history::{CONVERSATION_PAGE_ROWS, ConversationList, conversations_in};

use super::support::{send_all, store_real_contact};
use crate::contacts::support::{damage_key, revoked, revoked_key, with_revoked};
use crate::shared::Profile;

/// One conversation with an accepted contact for each row of a page, each contact holding
/// `revoked` as revoked keys.
fn page_of_contacts(database: &Database, revoked: &[RevokedKey]) -> Vec<AccountId> {
    (0..u32::try_from(CONVERSATION_PAGE_ROWS).unwrap())
        .map(|number| {
            let account = store_real_contact(database, number);
            let held = load(database, &account).unwrap().unwrap();
            let revoking = with_revoked(held.clone(), revoked);
            replace(database, &account, Some(&held), &revoking).unwrap();
            send_all(database, &account, &["a"]);
            account
        })
        .collect()
}

fn read_page(database: &Database) -> ConversationList {
    database
        .transaction(|transaction| conversations_in(transaction, 0, CONVERSATION_PAGE_ROWS))
        .unwrap()
}

#[test]
fn a_page_of_full_contacts_checks_one_key_a_row() {
    let checks = [MAX_REVOKED_KEYS, 0].map(|count| {
        let profile = Profile::new();
        page_of_contacts(&profile.database, &revoked(count));
        work_count::reset();
        let page = read_page(&profile.database);
        assert_eq!(page.rows().len(), CONVERSATION_PAGE_ROWS);
        work_count::take().canonical_key_checks
    });

    assert_eq!(checks[0], checks[1], "full contacts and small ones");
    assert_eq!(checks[0], u32::try_from(CONVERSATION_PAGE_ROWS).unwrap());
}

/// Only a writer that holds the database key makes such a row. The conversation is shown; the
/// contact itself stays refused, so nothing is sent to it.
#[test]
fn a_contact_whose_only_fault_is_a_bad_device_key_keeps_its_row() {
    let profile = Profile::new();
    let key = revoked_key(2);
    let accounts = page_of_contacts(&profile.database, &[key]);

    damage_key(&profile, &accounts[3], &key);

    let page = read_page(&profile.database);
    assert!(page.rows().iter().any(|row| row.account() == &accounts[3]));
    assert_eq!(page.rows().len(), CONVERSATION_PAGE_ROWS);
    assert_eq!(
        load(&profile.database, &accounts[3]).err(),
        Some(StoreError::Contact(ContactError::ContactMalformed))
    );
}
