// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F30 (e2e/flows.yaml): an account renames its handle (spec 3.6.5). A contact that verified
//! the account stays verified, because the verified state is bound to the account and not to the
//! name; the old name is withdrawn; a second rename inside 24 hours is refused and sends nothing;
//! a rename to a full name key is refused before the old name is withdrawn. A refusal that the
//! client cannot read beforehand ends as `RenameIncomplete`: the sdk tests of the username
//! publication cover it (`a_new_entry_refused_under_the_name_key_ends_the_rename_with_the_full_handle_held`).
//! The accounts are real, the node is the real `pigeon-node` binary on the loopback address, and
//! every call is the owned `Handle`'s.
//!
//! | test | what it proves |
//! | --- | --- |
//! | `a_rename_keeps_the_verified_state_and_withdraws_the_old_name` | the withdrawal and the new entry are sent in that order; the verified contact stays verified, with the same safety number, and still receives and sends |
//! | `a_second_rename_inside_a_day_is_refused_and_sends_nothing` | `RenameTooSoon` at once and 1 second before the limit; the node holds what it held |
//! | `a_rename_to_a_full_name_key_is_refused_up_front_and_withdraws_nothing` | the page of the new name key shows it full (the node's own cap): `NodeRefused` with nothing held and `Name: KeyFull`, the old name still published at the same version, nobody evicted, no rename clock started |
//! | `a_reserved_name_is_refused_before_anything_is_sent` | the reserved list applies to the first publication |
//!
//! The node reads the real clock and refuses a username dated after it, so the manual clock of the
//! renaming account starts 25 hours behind (a name published then is accepted) and is moved up to
//! the clock of this machine before the rename. The exact 24-hour boundary on the success side is
//! the unit test `a_rename_a_day_later_withdraws_the_old_name_under_both_keys_then_publishes_the_new_one`
//! of the username publication.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{sync::Arc, time::Duration};

use crate::support::{
    networks::network,
    node_process::NodeProcess,
    username::{
        Account, Person, account_ids, assert_stored_under, catch_up, clock_behind, entry_of,
        found_and_withdrawn, lookup, publish, roles_of, search_ids,
    },
};
use pigeon_core::handle_publication::{IndexKeys, PublicationRefusal, PublicationState};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_sdk::{
    HandleError, TypedSafetyNumber,
    profile::username::{HandleLookup, UsernameError},
};

const OLD_NAME: &str = "alice";
const NEW_NAME: &str = "alicia";
const DAY: Duration = Duration::from_hours(24);

/// An account that published `OLD_NAME` in `state` 25 hours ago on its own clock, then caught up.
async fn renamer(address: &str, state: PublicationState) -> (Person, Arc<ManualClock>) {
    let clock = clock_behind(DAY + Duration::from_hours(1));
    let account = Account::published_at(address).await;
    let handle = account.spawn_handle_on(&clock).await;
    let first = handle
        .publish_username(&network(), &roles_of(address), OLD_NAME, state)
        .await
        .unwrap();
    let kinds: &[IndexKind] = match state {
        PublicationState::FindableByName => &[IndexKind::FullHandle, IndexKind::Name],
        PublicationState::FullHandleOnly => &[IndexKind::FullHandle],
        PublicationState::NotPublished => &[],
    };
    assert_stored_under(&first, kinds);
    catch_up(&clock);
    (Person::over(account, handle, address).await, clock)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_keeps_the_verified_state_and_withdraws_the_old_name() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, _clock) = renamer(&address, PublicationState::FullHandleOnly).await;
    let (bob, carol, mallory) = (
        Person::start(&address).await,
        Person::start(&address).await,
        Person::start(&address).await,
    );
    let first_version = entry_of(&bob, &address, OLD_NAME, &alice).await.version;
    // Bob verifies Alice; Carol stays a contact nobody verified.
    let of_alice = bob
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    let of_bob = alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    assert_eq!(
        of_alice.safety_number().digits(),
        of_bob.safety_number().digits()
    );
    let digits = of_alice.safety_number().digits().to_owned();
    bob.handle
        .verify_contact(&alice.id, TypedSafetyNumber::new(&digits).unwrap())
        .await
        .unwrap();
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &carol.card)
        .await
        .unwrap();
    assert!(
        bob.handle
            .contact_trust(&alice.id)
            .await
            .unwrap()
            .verified()
    );

    let rename = publish(&alice, &address, NEW_NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();

    // The old name is withdrawn first, then the new entry takes the next version.
    let versions = assert_stored_under(&rename, &[IndexKind::FullHandle, IndexKind::FullHandle]);
    assert_eq!(versions, [first_version + 1, first_version + 2]);
    let new_lookup = lookup(&bob, &address, NEW_NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&new_lookup);
    assert_eq!(account_ids(found), [*alice.id.as_bytes()]);
    assert_eq!(withdrawn.len(), 0);
    let old_lookup = lookup(&bob, &address, OLD_NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&old_lookup);
    assert_eq!(found.len(), 0);
    assert_eq!(account_ids(withdrawn), [*alice.id.as_bytes()]);

    // The verified state is bound to the account: the rename moved nothing of it.
    let trust = bob.handle.contact_trust(&alice.id).await.unwrap();
    assert!(trust.verified() && !trust.changed());
    let number = bob.handle.contact_safety_number(&alice.id).await.unwrap();
    assert_eq!(number.digits(), digits);
    assert!(
        !bob.handle
            .contact_trust(&carol.id)
            .await
            .unwrap()
            .verified()
    );

    // Another account that takes the freed name is a different account: the contact does not move.
    publish(
        &mallory,
        &address,
        OLD_NAME,
        PublicationState::FullHandleOnly,
    )
    .await
    .unwrap();
    let taken = lookup(&bob, &address, OLD_NAME, &mallory).await;
    assert_eq!(
        account_ids(found_and_withdrawn(&taken).0),
        [*mallory.id.as_bytes()]
    );
    assert!(
        bob.handle
            .contact_trust(&alice.id)
            .await
            .unwrap()
            .verified()
    );

    // Sending goes on, with no identity-changed block and no reconfirmation.
    bob.send(&alice.card, b"after the rename").await;
    assert_eq!(alice.next_message().await, b"after the rename");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_rename_inside_a_day_is_refused_and_sends_nothing() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, clock) = renamer(&address, PublicationState::FullHandleOnly).await;
    let bob = Person::start(&address).await;
    publish(&alice, &address, NEW_NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    let entry = entry_of(&bob, &address, NEW_NAME, &alice).await;

    for moved in [Duration::ZERO, DAY.saturating_sub(Duration::from_secs(1))] {
        clock.advance(moved);
        let refused = publish(&alice, &address, "alina", PublicationState::FullHandleOnly).await;
        let Err(HandleError::Username(UsernameError::Refused(PublicationRefusal::RenameTooSoon {
            available_at,
        }))) = refused
        else {
            panic!("a rename inside a day must be refused with RenameTooSoon: {refused:?}");
        };
        assert_eq!(available_at, entry.published_at + DAY.as_secs());
        // Nothing was signed or sent: the node holds what it held.
        assert_eq!(entry_of(&bob, &address, NEW_NAME, &alice).await, entry);
        assert_eq!(
            lookup(&bob, &address, "alina", &alice).await,
            HandleLookup::NotFound
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rename_to_a_full_name_key_is_refused_up_front_and_withdraws_nothing() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes_with(&[
        "--max-handle-accounts-per-name-key",
        "2",
    ]);
    let (alice, _clock) = renamer(&address, PublicationState::FindableByName).await;
    let (bob, carol, mallory) = (
        Person::start(&address).await,
        Person::start(&address).await,
        Person::start(&address).await,
    );
    let first_version = entry_of(&bob, &address, OLD_NAME, &alice).await.version;
    for incumbent in [&carol, &mallory] {
        publish(
            incumbent,
            &address,
            NEW_NAME,
            PublicationState::FindableByName,
        )
        .await
        .unwrap();
    }

    let refused = publish(&alice, &address, NEW_NAME, PublicationState::FindableByName).await;

    // The page of the new name key says the node holds at most 2 accounts under it and it holds 2
    // besides Alice, so the runner stops before the first withdrawal (spec 3.6.5, ADR 0030).
    let Err(HandleError::Username(UsernameError::NodeRefused { held, refused, .. })) = refused
    else {
        panic!("a rename to a full name key must be refused up front: {refused:?}");
    };
    assert_eq!(held, IndexKeys::NONE);
    assert_eq!(
        refused
            .iter()
            .map(|key| (key.kind, key.outcome))
            .collect::<Vec<_>>(),
        [(IndexKind::Name, HandlePublishOutcome::KeyFull)]
    );
    // Nothing was withdrawn: the old name is still published under both keys, at the same version,
    // and nobody was evicted from the full name key.
    assert_eq!(
        entry_of(&bob, &address, OLD_NAME, &alice).await.version,
        first_version
    );
    assert_eq!(
        search_ids(&bob, &address, OLD_NAME).await,
        [*alice.id.as_bytes()]
    );
    assert_eq!(
        lookup(&bob, &address, NEW_NAME, &alice).await,
        HandleLookup::NotFound
    );
    let mut new_listed = search_ids(&bob, &address, NEW_NAME).await;
    new_listed.sort_unstable();
    let mut incumbents = vec![*carol.id.as_bytes(), *mallory.id.as_bytes()];
    incumbents.sort_unstable();
    assert_eq!(new_listed, incumbents);

    // Nothing was signed and no rename clock started: a rename at once to a name with room goes
    // through, and its withdrawal is the very next version after the old entry.
    let rename = publish(&alice, &address, "alina", PublicationState::FullHandleOnly)
        .await
        .unwrap();
    let versions = assert_stored_under(
        &rename,
        &[
            IndexKind::FullHandle,
            IndexKind::Name,
            IndexKind::FullHandle,
        ],
    );
    assert_eq!(
        versions,
        [first_version + 1, first_version + 1, first_version + 2]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserved_name_is_refused_before_anything_is_sent() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (Person::start(&address).await, Person::start(&address).await);

    let refused = publish(&alice, &address, "pigeon", PublicationState::FullHandleOnly).await;

    assert!(matches!(
        refused,
        Err(HandleError::Username(UsernameError::Refused(
            PublicationRefusal::ReservedName
        )))
    ));
    assert_eq!(
        lookup(&bob, &address, "pigeon", &alice).await,
        HandleLookup::NotFound
    );
}
