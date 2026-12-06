// SPDX-License-Identifier: AGPL-3.0-only
//! What `pending` does with the contact of a notices record: corruption of the
//! notices is refused, corruption of the contact is left to the contact's own
//! read, and a failure of the database is not hidden.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers;

use super::{ContactError, StoreError, attributed_account};

fn an_account() -> AccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

#[test]
fn a_stored_contact_gives_its_account() {
    let account = an_account();

    assert_eq!(attributed_account(Ok(Some(account))), Ok(Some(account)));
}

#[test]
fn notices_of_a_contact_that_is_not_stored_are_malformed() {
    assert_eq!(
        attributed_account(Ok(None)),
        Err(StoreError::Contact(
            ContactError::ContactDeviceNoticesMalformed
        ))
    );
}

#[test]
fn a_contact_that_is_not_canonical_is_skipped_not_reported_as_notices_corruption() {
    assert_eq!(
        attributed_account(Err(StoreError::Contact(ContactError::ContactMalformed))),
        Ok(None)
    );
}

#[test]
fn a_database_failure_stays_a_store_error() {
    assert_eq!(
        attributed_account(Err(StoreError::BackendFault(Some(10)))),
        Err(StoreError::BackendFault(Some(10)))
    );
    assert_eq!(
        attributed_account(Err(StoreError::BackendFault(None))),
        Err(StoreError::BackendFault(None))
    );
}
