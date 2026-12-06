// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F31 (e2e/flows.yaml): the handle of an account is published in one of three states in a
//! network (spec 3.6.4): not published, findable by full handle only, findable by name. The
//! accounts are real, the node is the real `pigeon-node` binary on the loopback address, and every
//! call is the owned `Handle`'s: `publish_username`, `find_username`, `search_usernames`.
//!
//! | test | what it proves |
//! | --- | --- |
//! | `the_three_states_decide_which_lookup_finds_the_handle` | a new network holds nothing; state 2 is found by full handle and never listed by name; state 3 is listed; each step back withdraws only what it must |
//! | `a_full_name_key_refuses_a_new_account_and_keeps_the_incumbents` | with a name key of 2, a third account in state 3 is refused with `KeyFull`, holds its full-handle entry and evicts nobody |
//!
//! Not asserted here: the per-account bound and the 90-day expiry (node tests of the handle store;
//! the node's clock is the real one), and the separation of two networks (unit tests of the
//! username publication).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{
    node_process::NodeProcess,
    username::{
        Person, account_ids, assert_stored_under, found_and_withdrawn, lookup, publish, search_ids,
    },
};
use pigeon_core::handle_publication::{IndexKeys, PublicationState};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_sdk::{
    HandleError,
    profile::username::{HandleLookup, UsernameError, UsernameOutcome},
};

const NAME: &str = "alice";

fn sorted(mut ids: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    ids.sort_unstable();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn the_three_states_decide_which_lookup_finds_the_handle() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let carol = Person::start(&address).await;

    // State 1 is what a new network holds: nothing is findable and a repeated choice sends nothing.
    assert_eq!(
        lookup(&bob, &address, NAME, &alice).await,
        HandleLookup::NotFound
    );
    assert_eq!(search_ids(&bob, &address, NAME).await.len(), 0);
    let unchanged = publish(&alice, &address, NAME, PublicationState::NotPublished).await;
    assert!(matches!(unchanged, Ok(UsernameOutcome::Unchanged)));

    // A second account in state 3 makes the name index non-empty, so what is absent below is
    // absent from a populated index.
    let carols = publish(&carol, &address, NAME, PublicationState::FindableByName)
        .await
        .unwrap();
    assert_stored_under(&carols, &[IndexKind::FullHandle, IndexKind::Name]);

    // State 2: found by the full handle, with the full suffix, never listed by name.
    let state_two = publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    assert_stored_under(&state_two, &[IndexKind::FullHandle]);
    let seen = lookup(&bob, &address, NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&seen);
    assert_eq!(account_ids(found), [*alice.id.as_bytes()]);
    assert_eq!(withdrawn.len(), 0);
    assert_eq!(
        search_ids(&bob, &address, NAME).await,
        [*carol.id.as_bytes()]
    );

    // State 3: the name key joins the full-handle key, which is not sent again.
    let state_three = publish(&alice, &address, NAME, PublicationState::FindableByName)
        .await
        .unwrap();
    assert_stored_under(&state_three, &[IndexKind::Name]);
    assert_eq!(
        sorted(search_ids(&bob, &address, NAME).await),
        sorted(vec![*alice.id.as_bytes(), *carol.id.as_bytes()])
    );

    // Back to state 2: only the name-key entry is withdrawn.
    let back_to_two = publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    assert_stored_under(&back_to_two, &[IndexKind::Name]);
    let seen = lookup(&bob, &address, NAME, &alice).await;
    assert_eq!(found_and_withdrawn(&seen).0.len(), 1);
    assert_eq!(
        search_ids(&bob, &address, NAME).await,
        [*carol.id.as_bytes()]
    );

    // Back to state 1: the full-handle key says the handle was withdrawn and whose it was.
    let back_to_one = publish(&alice, &address, NAME, PublicationState::NotPublished)
        .await
        .unwrap();
    assert_stored_under(&back_to_one, &[IndexKind::FullHandle]);
    let seen = lookup(&bob, &address, NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&seen);
    assert_eq!(found.len(), 0);
    assert_eq!(account_ids(withdrawn), [*alice.id.as_bytes()]);
    assert_eq!(
        search_ids(&bob, &address, NAME).await,
        [*carol.id.as_bytes()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_name_key_refuses_a_new_account_and_keeps_the_incumbents() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes_with(&[
        "--max-handle-accounts-per-name-key",
        "2",
    ]);
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let carol = Person::start(&address).await;
    let mallory = Person::start(&address).await;
    for incumbent in [&carol, &mallory] {
        let outcome = publish(incumbent, &address, NAME, PublicationState::FindableByName)
            .await
            .unwrap();
        assert_stored_under(&outcome, &[IndexKind::FullHandle, IndexKind::Name]);
    }

    let refused = publish(&alice, &address, NAME, PublicationState::FindableByName).await;

    let Err(HandleError::Username(UsernameError::NodeRefused { held, refused })) = refused else {
        panic!("a full name key must refuse the third account with NodeRefused: {refused:?}");
    };
    assert_eq!(
        held,
        IndexKeys {
            full_handle: true,
            name: false
        }
    );
    assert_eq!(
        refused
            .iter()
            .map(|key| (key.kind, key.outcome))
            .collect::<Vec<_>>(),
        [(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
    assert_eq!(published_count(&bob, &address, &alice).await, 1);
    assert_eq!(
        sorted(search_ids(&bob, &address, NAME).await),
        sorted(vec![*carol.id.as_bytes(), *mallory.id.as_bytes()])
    );
}

/// How many accounts the lookup of `publisher`'s full handle shows as published.
async fn published_count(reader: &Person, address: &str, publisher: &Person) -> usize {
    let seen = lookup(reader, address, NAME, publisher).await;
    found_and_withdrawn(&seen).0.len()
}
