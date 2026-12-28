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
//! | `a_strangers_copy_of_a_name_withdrawal_does_not_withdraw_the_full_handle` | a client with no account reads the withdrawal under the name key and sends it under the full-handle key: refused at the index key, and the full handle is still found |
//! | `a_strangers_copy_of_a_full_handle_entry_does_not_list_its_owner_by_name` | the same client sends the full-handle entry under the name key: refused at the index key, and the search by name stays empty |
//!
//! Not asserted here: the per-account bound and the 90-day expiry (node tests of the handle store;
//! the node's clock is the real one), and the separation of two networks (unit tests of the
//! username publication).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{
    TestSender, connector,
    networks::network,
    node_process::NodeProcess,
    username::{
        Person, account_ids, assert_stored_under, entry_of, found_and_withdrawn, lookup, publish,
        search_ids, suffix_of,
    },
};
use pigeon_core::handle_publication::{IndexKeys, PublicationState};
use pigeon_crypto::handle::{
    index_key::{HandleIndexKey, IndexKind},
    name::HandleName,
};
use pigeon_libp2p_client::directory_node::Libp2pDirectoryNode;
use pigeon_proto::{
    directory::{HandlePublishOutcome, HandleRefusedStep},
    identity_records::NetworkId,
};
use pigeon_sdk::{
    HandleError,
    directory::NetworkDirectory,
    port::NetworkEntry,
    profile::username::{HandleLookup, UsernameError, UsernameNode as _, UsernameOutcome},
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

    let Err(HandleError::Username(UsernameError::NodeRefused { held, refused, .. })) = refused
    else {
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

/// A client with no profile and no account, on a connection of its own to the node at `address`.
async fn stranger_at(address: &str) -> NetworkDirectory<Libp2pDirectoryNode> {
    NetworkDirectory::open(&connector(), NetworkEntry::public(), address)
        .await
        .unwrap()
}

/// The network of the flow as a raw request names it.
fn raw_network() -> NetworkId {
    NetworkId::new(network().as_bytes().to_vec()).unwrap()
}

/// The full-handle key and the name key of `NAME` of `person`, from public data only.
fn keys_of(person: &Person) -> (HandleIndexKey, HandleIndexKey) {
    let name = HandleName::from_canonical(NAME.as_bytes()).unwrap();
    (
        HandleIndexKey::full_handle(&name, &suffix_of(&person.id)),
        HandleIndexKey::name(&name),
    )
}

/// What the node answers when `stranger` sends the bytes `record` under `key`. The permit is the one
/// of a profile of another account, because a stranger has none.
async fn send_copy(
    stranger: &mut NetworkDirectory<Libp2pDirectoryNode>,
    key: &HandleIndexKey,
    record: &[u8],
) -> HandlePublishOutcome {
    stranger
        .publish_handle(
            key.kind(),
            &raw_network(),
            *key.as_bytes(),
            record,
            TestSender::new().permit(),
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_copy_of_a_name_withdrawal_does_not_withdraw_the_full_handle() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let mut stranger = stranger_at(&address).await;
    for state in [
        PublicationState::FindableByName,
        PublicationState::FullHandleOnly,
    ] {
        publish(&alice, &address, NAME, state).await.unwrap();
    }
    let before = entry_of(&bob, &address, NAME, &alice).await;
    assert_eq!(before.version, 1);

    // The withdrawal is public: anyone reads it under the name key.
    let (full_handle_key, name_key) = keys_of(&alice);
    let page = stranger
        .search_handles(&raw_network(), *name_key.as_bytes(), None)
        .await
        .unwrap();
    let [withdrawal] = page.records.as_slice() else {
        panic!("the name key must hold the one withdrawal of Alice");
    };
    let answer = send_copy(&mut stranger, &full_handle_key, withdrawal).await;

    // Both facts in one assertion, so a failure shows the answer and what it did to Alice.
    let seen = lookup(&bob, &address, NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&seen);
    assert_eq!(
        (answer, found, withdrawn),
        (
            HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey),
            vec![&before],
            vec![]
        )
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_copy_of_a_full_handle_entry_does_not_list_its_owner_by_name() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let mut stranger = stranger_at(&address).await;
    publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    assert_eq!(
        search_ids(&bob, &address, NAME).await,
        Vec::<[u8; 32]>::new()
    );

    let (full_handle_key, name_key) = keys_of(&alice);
    let served = stranger
        .lookup_handle(&raw_network(), *full_handle_key.as_bytes())
        .await
        .unwrap();
    let [entry] = served.as_slice() else {
        panic!("the full-handle key must hold the one entry of Alice");
    };
    let answer = send_copy(&mut stranger, &name_key, entry).await;

    assert_eq!(
        (answer, search_ids(&bob, &address, NAME).await),
        (
            HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey),
            vec![]
        )
    );
}
