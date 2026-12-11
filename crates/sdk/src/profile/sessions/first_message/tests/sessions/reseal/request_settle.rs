// SPDX-License-Identifier: AGPL-3.0-only
//! The settle at the acceptance (ADR 0021 section 2.6.2, "Owed acknowledgements", trigger (a)):
//! a send or an accept that commits the acceptance of a contact queues what that contact is owed,
//! once its grant is held, before anything else of the send runs.

use super::*;
use pigeon_store::seen_messages::Seen;

use super::super::seen_messages::{entry, id, queued_for};

#[tokio::test]
async fn a_send_settles_the_acknowledgements_its_contact_is_owed_once_the_acceptance_is_committed()
{
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Scene::taken(&alice, &bob, node, clock.clone()).await;
    // Bob sent Alice a text that she read before she accepted him; his grant is held since.
    alice
        .profile
        .plant_owed_id_for_a_test(&bob.account_id(), &id(5), bob.account.device_id());
    keep_grant_of(&alice, &bob);
    assert!(matches!(entry(&alice, &bob, &id(5)), Some(Seen::Owed(_))));
    assert_eq!(queued_for(&alice, &bob), 0);

    run.messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await
        .unwrap();

    assert!(
        matches!(entry(&alice, &bob, &id(5)), Some(Seen::Shown { .. })),
        "the acknowledgement was queued by the acceptance"
    );
}
