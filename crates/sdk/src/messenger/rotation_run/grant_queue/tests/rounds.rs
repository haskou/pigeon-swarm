// SPDX-License-Identifier: AGPL-3.0-only
//! HS3: two due rounds of one mailbox each reach their own version with their
//! own new write key, in stored order, in one run; a round that waits for its
//! registration holds the later rounds of its mailbox and no other mailbox
//! (spec section 4.5.7; row W5 of section 3.2.1).

use super::people::{PUBLIC, Rotating, outcomes, write_key_of};
use crate::{
    error::TransportError,
    messenger::{PendingStep, RoundOutcome},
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

#[tokio::test]
async fn a_round_that_waits_for_its_registration_does_not_hold_the_round_of_another_mailbox() {
    let mut rotating = Rotating::new();
    rotating.add_mailbox(b"second");
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    // The first registration, the one of the run in `public`, gets no answer.
    rotating
        .nodes
        .answer_registrations([Err(TransportError::TimedOut)]);

    // One run per network, each over the nodes of its own network.
    let waiting = rotating.run().await;
    let other = rotating.run_in(b"second").await;

    assert_eq!(outcomes(&waiting), vec![WAITS]);
    assert_eq!(outcomes(&other), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 2]);
}
