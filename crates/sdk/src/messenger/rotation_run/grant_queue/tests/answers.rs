// SPDX-License-Identifier: AGPL-3.0-only
//! HS6: what the class U node answers to the registration of version + 1
//! (spec section 4.5.3; ADR 0021 section 2.3; rows W5 and W6 of section
//! 3.2.1). `QUOTA_EXCEEDED`, `REGISTRATION_CLOSED` and a node that does not
//! answer are no refusal of the record: the round waits for its registration,
//! no further version and no further key is made, and the next run sends the
//! same version. Only `DENIED` makes the next version, once per run.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::people::{PUBLIC, Rotating, outcomes, write_key_of};
use crate::{
    error::TransportError,
    messenger::{PendingStep, RoundOutcome},
};

const WAITS: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

fn due() -> Rotating {
    let mut rotating = Rotating::new();
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    rotating
}

/// The round waits after `answer`, keeps version 2 and its key, and the next
/// run registers version 2 and completes.
async fn waits_on_version_two_after(answer: TransportError) {
    let rotating = due();
    rotating.nodes.answer_registrations([Err(answer)]);

    let report = rotating.run().await;

    assert_eq!(outcomes(&report), vec![WAITS]);
    assert_eq!(rotating.nodes.registrations_sent(), vec![2], "one send");
    let waiting = rotating.mailbox(PUBLIC);
    assert_eq!(waiting.registration_version(), 2, "no further version");
    assert_eq!(rotating.links(), vec![Some(2)]);

    let report = rotating.run().await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 2]);
    let after = rotating.mailbox(PUBLIC);
    assert_eq!(after.registration_version(), 2);
    assert_eq!(write_key_of(&after), write_key_of(&waiting), "no new key");
}

#[tokio::test]
async fn quota_exceeded_leaves_the_round_waiting_and_makes_no_further_version() {
    waits_on_version_two_after(TransportError::Rejected(ErrorCode::QuotaExceeded)).await;
}

#[tokio::test]
async fn registration_closed_leaves_the_round_waiting_and_makes_no_further_version() {
    waits_on_version_two_after(TransportError::Rejected(ErrorCode::RegistrationClosed)).await;
}

#[tokio::test]
async fn a_node_that_does_not_answer_leaves_the_round_waiting_and_makes_no_further_version() {
    waits_on_version_two_after(TransportError::TimedOut).await;
}

#[tokio::test]
async fn a_denied_version_rotates_once_and_a_second_denied_leaves_the_round_waiting() {
    let rotating = due();
    let denied = || Err(TransportError::Rejected(ErrorCode::Denied));
    rotating.nodes.answer_registrations([denied(), denied()]);

    let report = rotating.run().await;

    assert_eq!(outcomes(&report), vec![WAITS]);
    assert_eq!(
        rotating.nodes.registrations_sent(),
        vec![2, 3],
        "one rotation in the run, no more"
    );
    assert_eq!(rotating.mailbox(PUBLIC).registration_version(), 3);
    assert_eq!(rotating.links(), vec![Some(2)], "the link stays");

    let report = rotating.run().await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.registrations_sent(),
        vec![2, 3, 3],
        "the resumed round sends the stored version, no new key"
    );
}
