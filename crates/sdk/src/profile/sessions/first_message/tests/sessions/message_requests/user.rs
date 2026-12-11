// SPDX-License-Identifier: AGPL-3.0-only
//! What the user's own actions do to a request: the delete of the contact removes its records and
//! leaves its replay refused at the open; a deleted account that comes back as a request and is
//! then evicted leaves the tombstone the delete wrote.

use pigeon_crypto::error::CryptoError;
use pigeon_store::contacts::load_tombstone;

use super::*;
use crate::error::CoreCause;

#[test]
fn a_request_the_user_deleted_leaves_no_request_records_and_its_replay_is_refused_at_the_open() {
    let bob = bob(0);
    let from = stranger(0);
    let message = bob.first_message_from(&from, 0, b"may I write to you?");
    assert!(open_at(&bob, &message, 10).is_ok());
    assert!(holds_request(&bob, &from));

    bob.profile.delete_contact(&from.account_id()).unwrap();

    assert!(!holds_request(&bob, &from));
    assert!(
        bob.profile
            .database
            .get(&list_name(&from))
            .unwrap()
            .is_none()
    );
    assert_eq!(request_count(&bob), 0);
    assert_eq!(
        seen_base_key_rows(&bob),
        1,
        "a delete keeps the seen base keys"
    );
    let before = every_row(&bob);

    let replayed = open_at(&bob, &message, 20);

    assert!(
        matches!(
            replayed,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::DuplicateMessage
            ))))
        ),
        "{replayed:?}"
    );
    assert_eq!(every_row(&bob), before);
}

#[test]
fn a_deleted_account_that_returns_as_a_request_and_is_evicted_leaves_its_tombstone() {
    let _cap = lower_request_cap(1);
    let bob = bob(4);
    let (from, other) = (stranger(0), stranger(1));
    arrives(&bob, &from, 0, 10);
    bob.profile.delete_contact(&from.account_id()).unwrap();
    assert!(
        load_tombstone(&bob.profile.database, &from.account_id())
            .unwrap()
            .is_some()
    );

    arrives(&bob, &from, 1, 20);
    assert!(head_of(&bob, &from).unwrap().tombstone_removed());
    assert!(
        load_tombstone(&bob.profile.database, &from.account_id())
            .unwrap()
            .is_none(),
        "the return removed the tombstone"
    );
    arrives(&bob, &other, 2, 30);

    assert!(!holds_request(&bob, &from));
    assert!(!holds_contact(&bob, &from));
    assert!(
        load_tombstone(&bob.profile.database, &from.account_id())
            .unwrap()
            .is_some(),
        "the eviction wrote back the tombstone the request had removed"
    );
}
