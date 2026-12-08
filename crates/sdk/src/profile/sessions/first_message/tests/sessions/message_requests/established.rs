// SPDX-License-Identifier: AGPL-3.0-only
//! A message on an established session of a request (a ratchet message, not a first message):
//! the byte bound of the session rows holds there too, and an accepted correspondent is not
//! checked. Two real profiles with real sessions; the stranger is `alice` and the request is held
//! by `bob`.

use pigeon_core::message_requests::SESSION_BYTES_BOUND;
use pigeon_store::correspondents;

use super::*;

/// Every row of the database of `party`, name and value.
fn every_row_of(party: &Party) -> Vec<(String, Vec<u8>)> {
    let database = &party.profile.database;
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// Bob holds the request of alice, and alice's next message is a ratchet message of the session
/// the first message started. Another device of alice's account then holds a session row of
/// exactly the bound at bob's.
async fn bob_holds_a_request_with_a_full_account() -> (Party, Party, Vec<u8>) {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");
    let established = send(&alice, &mut bob, b"second").await.unwrap();
    assert!(!starts_session(&established), "a ratchet message");
    let other = sender_as_device("alice", 2);
    assert_eq!(other.account_id(), alice.account_id());
    let name = row_name(&SessionRecordAddress::of(&other.device.remote).unwrap());
    bob.plant_row_at(
        &name,
        &vec![0; usize::try_from(SESSION_BYTES_BOUND).unwrap()],
    );
    (alice, bob, established)
}

#[tokio::test]
async fn a_ratchet_message_of_a_request_over_the_byte_bound_is_refused_for_good_and_stores_nothing()
{
    let (_alice, bob, established) = bob_holds_a_request_with_a_full_account().await;
    let before = every_row_of(&bob);

    let refused = open(&bob, &established);

    assert!(
        matches!(refused, Err(ReceiveError::RequestSessionTooLarge)),
        "{refused:?}"
    );
    assert_eq!(every_row_of(&bob), before);
}

#[tokio::test]
async fn the_same_ratchet_message_of_an_accepted_correspondent_is_not_checked() {
    let (alice, bob, established) = bob_holds_a_request_with_a_full_account().await;
    correspondents::add(&bob.profile.database, &alice.account_id()).unwrap();

    let opened = open(&bob, &established);

    assert_eq!(opened.unwrap().as_slice(), b"second");
}
