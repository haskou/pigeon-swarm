// SPDX-License-Identifier: AGPL-3.0-only
//! What the owner of a node changes later does not strand the people it already serves (ADR 0030
//! section 2): a username is taken back after its name was reserved, and an account that holds a
//! place publishes a username after the node closed to new identities. The node is the real
//! `pigeon-node` binary, started twice on one data directory and one address.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{
    networks::network,
    node_process::{IDENTITY_FLAGS, MAILBOX_FLAGS, NodeProcess},
    username::{
        Account, Person, account_ids, assert_stored_under, entry_of, found_and_withdrawn, lookup,
        publish, roles_of, search_ids,
    },
};
use pigeon_core::handle_publication::{IndexKeys, PublicationState};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::{HandlePublishOutcome, HandleRefusedStep};
use pigeon_sdk::{
    HandleError,
    error::SdkError,
    profile::username::{UsernameError, UsernameOutcome},
};

const NAME: &str = "alice";
const BOTH_KEYS: [IndexKind; 2] = [IndexKind::FullHandle, IndexKind::Name];

/// A request rate over the one of the test, so the node answers every request.
const RATE_FLAGS: [&str; 4] = ["--requests-per-second", "200", "--request-burst", "200"];

/// The default names and `alice`: the flag replaces the whole list.
const RESERVING_ALICE: [&str; 2] = [
    "--reserved-handle-name",
    "pigeon,admin,administrator,support,system,security,root,alice",
];

/// The network `public` in hexadecimal, on a node that takes no new identity.
const CLOSED_SERVING_PUBLIC: [&str; 2] = ["--served-network", "7075626c6963"];

/// Restarts `node` with `flag_groups` and waits until it listens at `address` again.
fn restart(node: &mut NodeProcess, address: &str, flag_groups: &[&[&str]]) {
    node.restart_with(&flag_groups.concat());
    assert_eq!(node.address(), address, "the same node at the same address");
}

/// Asserts that the node refused the record under every key at `step` and holds none.
#[track_caller]
fn assert_refused_at(outcome: Result<UsernameOutcome, HandleError>, step: HandleRefusedStep) {
    let Err(HandleError::Username(UsernameError::NodeRefused { held, refused, .. })) = outcome
    else {
        panic!("the node must refuse the username: {outcome:?}");
    };
    assert_eq!(held, IndexKeys::NONE);
    let answers: Vec<_> = refused.iter().map(|key| (key.kind, key.outcome)).collect();
    assert_eq!(
        answers,
        BOTH_KEYS.map(|kind| (kind, HandlePublishOutcome::Refused(step)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_username_is_taken_back_after_the_owner_of_the_node_reserved_its_name() {
    let (mut node, address) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let findable = PublicationState::FindableByName;
    let published = publish(&alice, &address, NAME, findable).await.unwrap();
    assert_stored_under(&published, &BOTH_KEYS);

    restart(
        &mut node,
        &address,
        &[
            &MAILBOX_FLAGS,
            &IDENTITY_FLAGS,
            &RATE_FLAGS,
            &RESERVING_ALICE,
        ],
    );

    // The entry stays until its owner takes it back, and nobody else gets the name.
    assert_eq!(entry_of(&bob, &address, NAME, &alice).await.version, 1);
    assert_refused_at(
        publish(&bob, &address, NAME, findable).await,
        HandleRefusedStep::Name,
    );

    let roles = roles_of(&address);
    let withdrawn = alice.handle.withdraw_username(&network(), &roles).await;
    assert_stored_under(&withdrawn.unwrap(), &BOTH_KEYS);
    let status = alice.handle.username_status(&network()).await.unwrap();
    let status = status.expect("the name stays in the own record");
    assert_eq!(
        (status.state, status.send_pending),
        (PublicationState::NotPublished, false)
    );
    let seen = lookup(&bob, &address, NAME, &alice).await;
    let (found, taken_back) = found_and_withdrawn(&seen);
    assert_eq!(found.len(), 0);
    assert_eq!(account_ids(taken_back), [*alice.id.as_bytes()]);
    assert_eq!(search_ids(&bob, &address, NAME).await.len(), 0);

    let again = alice.handle.withdraw_username(&network(), &roles).await;
    assert!(matches!(again, Ok(UsernameOutcome::Unchanged)), "{again:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_with_a_place_publishes_its_first_username_after_the_node_closed() {
    let (mut node, address) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let alice = Person::start(&address).await;
    let bob = Person::start(&address).await;
    let findable = PublicationState::FindableByName;

    restart(
        &mut node,
        &address,
        &[&MAILBOX_FLAGS, &RATE_FLAGS, &CLOSED_SERVING_PUBLIC],
    );

    let published = publish(&alice, &address, NAME, findable).await.unwrap();
    assert_stored_under(&published, &BOTH_KEYS);
    assert_eq!(entry_of(&bob, &address, NAME, &alice).await.version, 1);
    assert_eq!(
        search_ids(&bob, &address, NAME).await,
        [*alice.id.as_bytes()]
    );

    let (carol, answer) = Account::offered_to(&address).await;
    assert_eq!(answer, Err(SdkError::RegistrationClosed));
    let handle = carol.spawn_handle().await;
    let refused = handle
        .publish_username(&network(), &roles_of(&address), "carol", findable)
        .await;
    handle.close().await.unwrap();
    assert_refused_at(refused, HandleRefusedStep::NotAdmitted);
}
