// SPDX-License-Identifier: AGPL-3.0-only
//! HS3: two due rounds of one mailbox each reach their own version with their
//! own new write key, in stored order, in one run; a round that waits for its
//! registration holds the later rounds of its mailbox and no other mailbox
//! (spec section 4.5.7; row W5 of section 3.2.1).

use std::time::Duration;

use super::{
    delivery::MESSAGES_WAIT,
    people::{PUBLIC, RefusingQueue, Rotating, TakingQueue, outcomes, roles, write_key_of},
};
use crate::{
    error::TransportError,
    identifiers::NetworkId as SdkNetworkId,
    messenger::{Messenger, PendingStep, RoundOutcome},
    registration::RotationRetryCause,
    test_network::network,
    test_support::mesh::Mesh,
};

const WAITS: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

/// A device with two rounds of its mailbox in `public` that are both due: the
/// first was handed out (sealed) before the second revocation was learned.
fn two_due_rounds() -> Rotating {
    let mut rotating = Rotating::new();
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    assert_eq!(rotating.links(), vec![None], "the first round is sealed");
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    assert_eq!(rotating.links(), vec![None, None], "two due rounds");
    rotating
}

#[tokio::test]
async fn two_due_rounds_of_one_mailbox_register_two_versions_with_two_new_keys_in_one_run() {
    let rotating = two_due_rounds();
    let first_key = write_key_of(&rotating.mailbox(PUBLIC));

    let report = rotating.run().await;

    assert_eq!(
        outcomes(&report),
        vec![RoundOutcome::Completed, RoundOutcome::Completed]
    );
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 3]);
    let after = rotating.mailbox(PUBLIC);
    assert_eq!(after.registration_version(), 3);
    assert_ne!(write_key_of(&after), first_key, "a new key");
    assert_eq!(rotating.links(), Vec::new(), "both rounds are gone");
}

#[tokio::test]
async fn a_round_that_waits_for_its_registration_holds_the_later_round_of_its_mailbox() {
    let rotating = two_due_rounds();
    rotating.nodes.take_class_u_down();

    let report = rotating.run().await;

    assert_eq!(outcomes(&report), vec![WAITS, WAITS]);
    assert_eq!(
        rotating.mailbox(PUBLIC).registration_version(),
        2,
        "only the first round made its key"
    );
    assert_eq!(
        rotating.links(),
        vec![Some(2), None],
        "the held round is not linked"
    );
    let version_two_key = write_key_of(&rotating.mailbox(PUBLIC));

    rotating.nodes.bring_class_u_up();
    let report = rotating.run().await;

    assert_eq!(
        outcomes(&report),
        vec![RoundOutcome::Completed, RoundOutcome::Completed]
    );
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 3]);
    let after = rotating.mailbox(PUBLIC);
    assert_eq!(after.registration_version(), 3);
    assert_ne!(
        write_key_of(&after),
        version_two_key,
        "the second round has its own key"
    );
}

/// The network of the second own mailbox of these tests; it stands after `public`.
const SECOND: &[u8] = b"second";

/// What `messenger` shows of the rounds that wait: network and cause, in order.
fn shown(messenger: &Messenger<'_, Mesh>) -> Vec<(SdkNetworkId, RotationRetryCause)> {
    messenger
        .rotation_status()
        .iter()
        .map(|rotation| (rotation.network().clone(), rotation.cause()))
        .collect()
}

fn network_id(name: &[u8]) -> SdkNetworkId {
    SdkNetworkId::from_proto(network(name))
}

/// The two runs share one messenger, so they share its waits.
#[tokio::test]
async fn a_round_that_waits_in_one_network_does_not_hold_the_round_of_another_network() {
    let mut rotating = Rotating::new();
    rotating.add_mailbox(SECOND);
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    let messenger = rotating.messenger();
    let (roles, queue) = (roles(), TakingQueue::default());
    rotating.nodes.take_class_u_down();
    let waiting = messenger
        .run_due_rotations(&network_id(PUBLIC), &roles, &queue)
        .await;
    rotating.nodes.bring_class_u_up();

    let other = messenger
        .run_due_rotations(&network_id(SECOND), &roles, &queue)
        .await;

    assert_eq!(outcomes(&waiting), vec![WAITS]);
    assert_eq!(outcomes(&other), vec![RoundOutcome::Completed]);
    assert_eq!(
        shown(&messenger),
        vec![(network_id(PUBLIC), RotationRetryCause::NoAnswer)],
        "the run in one network leaves the wait of the other"
    );
}

#[tokio::test]
async fn the_status_is_ascending_by_network_and_names_the_registration_first() {
    let mut rotating = Rotating::new();
    rotating.add_mailbox(SECOND);
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    assert_eq!(rotating.links().len(), 2, "the rounds are sealed");
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    let messenger = rotating.messenger();
    let roles = roles();
    // The mailbox in `second` waits for its registration. In `public` the first round registers
    // and waits for its messages, and the second round waits for its registration.
    rotating.nodes.answer_registrations([
        Err(TransportError::TimedOut),
        Ok(()),
        Err(TransportError::TimedOut),
    ]);

    for name in [SECOND, PUBLIC] {
        messenger
            .run_due_rotations(&network_id(name), &roles, &RefusingQueue)
            .await
            .unwrap();
    }

    assert_eq!(
        shown(&messenger),
        vec![
            (network_id(PUBLIC), RotationRetryCause::NoAnswer),
            (network_id(PUBLIC), RotationRetryCause::GrantMessages),
            (network_id(SECOND), RotationRetryCause::NoAnswer),
        ]
    );
}

/// The registration of a round holds the later rounds of its mailbox while it waits; the messages
/// of a round hold none, also at the retry.
#[tokio::test]
async fn the_retry_of_the_messages_of_a_round_leaves_the_wait_of_a_later_registration() {
    let rotating = two_due_rounds();
    let messenger = rotating.messenger();
    rotating
        .nodes
        .answer_registrations([Ok(()), Err(TransportError::TimedOut)]);
    let first = messenger
        .run_due_rotations(&network_id(PUBLIC), &roles(), &RefusingQueue)
        .await;
    assert_eq!(outcomes(&first), vec![MESSAGES_WAIT, WAITS]);

    rotating.scene.clock.advance(Duration::from_secs(60));
    let second = messenger
        .run_due_rotations(&network_id(PUBLIC), &roles(), &TakingQueue::default())
        .await;

    assert_eq!(
        outcomes(&second),
        vec![RoundOutcome::Completed, RoundOutcome::Completed]
    );
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 3, 3]);
    assert_eq!(shown(&messenger), Vec::new());
}
