// SPDX-License-Identifier: AGPL-3.0-only
//! A receive of a message of a sibling races a keep of the own list (spec
//! section 3.10.4 point 6 and 3.11.3 step 1; cases F9 and F10 of the holder of
//! the card): another handle of the same file commits a list between the read
//! of the holder and the write of the message, and the write asks for the holder
//! again inside its transaction. Real profiles, real signed lists.

use pigeon_crypto::session::record::SessionRecordAddress;

use super::{own_support::*, revoked_support::*, *};

/// Another handle of the file of `party` keeps `list` the next time the receive
/// of `party` reaches its commit (the test hook); the hook lives as long as the
/// returned guard.
fn keep_through_another_handle_before_the_commit(party: &Party, list: Vec<u8>) -> BeforeCommitHook {
    let (path, seed) = (
        party.directory.path().join("profile.db"),
        party.seed.clone(),
    );
    let other_handle =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), &seed))
            .unwrap();
    let (account_id, doc) = (party.account_id(), party.identity_doc.clone());
    set_before_commit(move |_| {
        other_handle
            .keep_published_records(&account_id, &doc, &list)
            .unwrap();
    })
}

/// `siblings.one` has a first message of `siblings.two` to open, and a hook that
/// keeps `list`: the nothing-stored checks of every race of a first message.
fn assert_first_message_refused_by_the_racing_keep(
    siblings: &Siblings,
    first: &[u8],
    list: Vec<u8>,
) {
    let held = held_ids(&siblings.one);
    let _hook = keep_through_another_handle_before_the_commit(&siblings.one, list);

    let refused = open(&siblings.one, first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(siblings.one.session_row_count(), 0, "no session was stored");
    assert_eq!(held_ids(&siblings.one), held, "no one-time prekey spent");
    assert_no_own_contact_or_trust(&siblings.one);
    let name = SessionRecordAddress::of(&siblings.two.remote()).unwrap();
    assert!(value_at(&siblings.one, &row_name(&name)).is_none());
}

#[tokio::test]
async fn a_revocation_committed_between_the_bind_and_the_commit_refuses_the_message_and_stores_no_session()
 {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"races a revocation").await;
    let revoking_list = list_of(
        &siblings.one,
        3,
        &revoking(
            both(&siblings.one, &siblings.two),
            2,
            &key_of(&siblings.two),
        ),
    );

    assert_first_message_refused_by_the_racing_keep(&siblings, &first, revoking_list);
}

#[tokio::test]
async fn a_relink_of_the_id_committed_between_the_bind_and_the_commit_refuses_the_message() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"races a relink").await;
    // The list revokes the key the message was bound to and gives its id to a
    // new key: the id still has an active holder, but not the one that was bound.
    let mut devices = revoking(
        both(&siblings.one, &siblings.two),
        2,
        &key_of(&siblings.two),
    );
    devices
        .add(siblings.two.account.device_id(), stranger_key())
        .unwrap();
    let relinking_list = list_of(&siblings.one, 3, &devices);

    assert_first_message_refused_by_the_racing_keep(&siblings, &first, relinking_list);
}

#[tokio::test]
async fn a_revocation_committed_between_the_read_and_the_write_of_an_established_message_refuses_it()
 {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"one").await;
    open(&siblings.one, &first).unwrap();
    let reply = send(&siblings.one, &mut siblings.two, b"reply")
        .await
        .unwrap();
    open(&siblings.two, &reply).unwrap();
    let established = send(&siblings.two, &mut siblings.one, b"two")
        .await
        .unwrap();
    assert!(!starts_session(&established));
    let revoking_list = list_of(
        &siblings.one,
        3,
        &revoking(
            both(&siblings.one, &siblings.two),
            2,
            &key_of(&siblings.two),
        ),
    );
    let _hook = keep_through_another_handle_before_the_commit(&siblings.one, revoking_list);

    let refused = open(&siblings.one, &established);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert!(
        siblings.one.row_for(&siblings.two).is_none(),
        "the keep deleted the row"
    );
    assert_no_own_contact_or_trust(&siblings.one);
}
