// SPDX-License-Identifier: AGPL-3.0-only
//! What the profile gives the receiver for the one learning fetch a refused
//! sibling message triggers (spec section 3.10.4 point 4; card PS-1309, tests
//! L13 to L15 of the holder note, the profile half; the receiver half is
//! `messenger/receiver/tests/own_list_fetch.rs`). Same scene as
//! `own_adoption`.

use pigeon_net::directory::{DirectoryRequest, RecordKind};

use super::{
    confirmation::serve_list,
    own_adoption::{third_version, trio},
    own_support::{both, first_message_to, keep, learn_own, list_of, revoking, stranger_key},
    revoked_support::key_of,
    *,
};
use crate::own_recheck::OwnListLearner;

#[tokio::test]
async fn a_refused_sibling_message_opens_after_the_learning_fetch_the_receiver_makes() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    keep(&trio.three, &v3);
    let first = first_message_to(&trio.three, &mut trio.one).await;
    let refused = open(&trio.one, &first);
    assert!(matches!(refused, Err(ReceiveError::OwnHolderNotKept)));
    serve_list(&mut trio.one, v3.clone()).await;

    let asked = list_fetches(&trio.one);
    // What the receiver does on that refusal: one fetch on its class N
    // connection, run as a learning exit, then the blob once more.
    let account = &trio.one.account;
    trio.one
        .served
        .learn_own_list(&trio.one.profile, account)
        .await
        .unwrap();

    assert!(matches!(
        open(&trio.one, &first).unwrap(),
        Received::Control
    ));
    assert!(trio.one.profile.lists_fetched.served());
    let fetches = list_fetches(&trio.one) - asked;
    assert_eq!(fetches, 1, "one request for the own list");
}

#[tokio::test]
async fn the_trigger_halves_and_the_refusals_that_never_trigger() {
    let mut trio = trio().await;
    let first = first_message_to(&trio.two, &mut trio.one).await;
    // (a) A claimed id the kept list gives to no usable holder.
    keep(
        &trio.one,
        &list_of(
            &trio.one,
            3,
            &revoking(both(&trio.one, &trio.two), 2, &key_of(&trio.two)),
        ),
    );
    assert!(matches!(
        open(&trio.one, &first),
        Err(ReceiveError::OwnHolderNotKept)
    ));

    // (c) A device whose own key is revoked cannot learn: the refusal stays.
    let revoked_own = revoking(both(&trio.one, &trio.two), 1, &key_of(&trio.one));
    learn_own(&trio.one, &list_of(&trio.one, 4, &revoked_own));
    assert!(matches!(
        open(&trio.one, &first),
        Err(ReceiveError::NoActiveHolder)
    ));
}

#[tokio::test]
async fn a_device_whose_own_key_is_revoked_keeps_the_binding_refusal() {
    let mut trio = trio().await;
    let first = first_message_to(&trio.two, &mut trio.one).await;
    // A larger key holds the id of the sibling in the kept list, so the message
    // is bound to that key and does not bind; the own key is revoked in a list
    // the device observed.
    let own = key_of(&trio.one);
    let sibling = key_of(&trio.two);
    let newcomer = loop {
        let candidate = stranger_key();
        if candidate.serialize() > sibling.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(trio.two.account.device_id(), newcomer).unwrap();
    let standby = both(&trio.one, &trio.two).merge(&other).unwrap();
    keep(&trio.one, &list_of(&trio.one, 3, &standby));
    learn_own(
        &trio.one,
        &list_of(&trio.one, 4, &revoking(standby, 1, &own)),
    );

    // A device that cannot learn gets the binding error itself, never the
    // refusal that triggers the learning fetch.
    let refused = open(&trio.one, &first);
    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreError::Binding(
                BindingError::Invalid
            )))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_try_of_the_receive_fetch_is_once_per_open() {
    let mut trio = trio().await;
    assert!(trio.one.profile.try_first_own_list_fetch());
    assert!(
        !trio.one.profile.try_first_own_list_fetch(),
        "marked, whatever came of it"
    );

    trio.one.restart();

    assert!(
        trio.one.profile.try_first_own_list_fetch(),
        "a new open asks again"
    );
}

/// How many `DeviceList` requests the directory of `party` saw.
fn list_fetches(party: &Party) -> usize {
    let list = |request: &&DirectoryRequest| {
        matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        )
    };
    party.served.node().requests.iter().filter(list).count()
}

#[tokio::test]
async fn a_poisoned_state_reads_as_nothing_served_and_nothing_to_try() {
    let trio = trio().await;
    trio.one.profile.lists_fetched.poison_for_a_test();

    // Fail closed: no answer is recorded, none is read, and no fetch is made.
    trio.one.profile.lists_fetched.mark_served();
    assert!(!trio.one.profile.lists_fetched.served());
    assert!(!trio.one.profile.try_first_own_list_fetch());
}
