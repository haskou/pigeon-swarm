// SPDX-License-Identifier: AGPL-3.0-only
//! What the class U node answers to the registration of version + 1
//! (spec section 4.5.3; ADR 0021 section 2.3; rows W5 and W6 of section
//! 3.2.1). `QUOTA_EXCEEDED`, `REGISTRATION_CLOSED` and a node that does not
//! answer are no refusal of the record: the round waits for its registration,
//! no further version and no further key is made, and the next run sends the
//! same version. Only `DENIED` makes the next version, once per run.

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{due_scene, outcomes};
use crate::{
    error::TransportError,
    messenger::{PendingStep, RoundOutcome},
};

const WAITS: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

/// The round waits after `answer`, keeps version 2 and its key, and the next
/// run registers version 2 and completes.
async fn waits_on_version_two_after(answer: TransportError) {
    let scene = due_scene();
    scene.mesh.answer_registrations([Err(answer)]);

    let report = scene.run().await;

    assert_eq!(outcomes(&report), vec![WAITS]);
    assert_eq!(scene.mesh.registrations_sent(), vec![2], "one send");
    let waiting = scene.mailbox();
    assert_eq!(waiting.registration_version(), 2, "no further version");
    assert_eq!(scene.rotated_versions(), vec![Some(2)]);

    let report = scene.run().await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registrations_sent(), vec![2, 2]);
    let after = scene.mailbox();
    assert_eq!(after.registration_version(), 2);
    let [before, after] =
        [waiting, after].map(|mailbox| MailboxWriteKey::public_key(mailbox.write_key()).unwrap());
    assert_eq!(after, before, "no new key");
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
    let scene = due_scene();
    let denied = || Err(TransportError::Rejected(ErrorCode::Denied));
    scene.mesh.answer_registrations([denied(), denied()]);

    let report = scene.run().await;

    assert_eq!(outcomes(&report), vec![WAITS]);
    assert_eq!(
        scene.mesh.registrations_sent(),
        vec![2, 3],
        "one rotation in the run, no more"
    );
    assert_eq!(scene.mailbox().registration_version(), 3);
    assert_eq!(scene.rotated_versions(), vec![Some(2)], "the link stays");

    let report = scene.run().await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        scene.mesh.registrations_sent(),
        vec![2, 3, 3],
        "the resumed round sends the stored version, no new key"
    );
}
