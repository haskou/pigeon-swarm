// SPDX-License-Identifier: AGPL-3.0-only
//! An acknowledgement inside a message of a sibling device of the own account (ADR 0021
//! section 2.6.2, "Acknowledgement"): the message is refused whole by the kind rule of the
//! core inbox (ADR 0025 section 9.11) with a typed error, and nothing it names or carries is
//! stored. Real profiles of one account, real sessions, real signed lists; the sibling seals
//! what the product send never builds.

use pigeon_core::{
    error::CoreError,
    outbox::{
        MessageId,
        state::{DeliveryState, Round, Trigger},
    },
};

use pigeon_proto::payload_envelope::PayloadEnvelopeError;

use super::{own_support::*, revoked_support::*, *};
use crate::error::CoreCause;

/// `one` holds a text copy for its sibling `two` that a node took and that awaits the
/// acknowledgement of its id.
fn awaiting_copy(one: &Party, two: &Party) -> MessageId {
    let id = MessageId::from_bytes([7; 16]);
    let now = one.profile.outbox_now().unwrap();
    one.profile
        .plant_queued_copy_for_tests(&two.remote(), id, now);
    one.profile
        .end_queued_copy(&two.remote(), &id, Trigger::NodeAccepted)
        .unwrap();
    assert_eq!(
        one.profile.copy_state(&id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First))
    );
    id
}

/// `blob` is refused whole by the kind rule of the own account (ADR 0025 section 9.11): the
/// typed error, and the store holds what it held, the copy `id` still awaiting its acknowledgement.
fn assert_refused_whole(one: &Party, blob: &[u8], id: &MessageId) {
    let before = snapshot(one);

    let refused = open(one, blob);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreCause(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::OwnPayloadNotGrantBatch
            ))))
        ),
        "{refused:?}"
    );
    assert!(snapshot(one) == before, "nothing was stored");
    assert_eq!(
        one.profile.copy_state(id).unwrap(),
        Some(DeliveryState::AwaitingAck(Round::First)),
        "the copy it names still awaits"
    );
}

#[tokio::test]
async fn a_first_message_of_a_sibling_that_carries_an_acknowledgement_is_refused_whole() {
    let mut siblings = siblings().await;
    let Siblings { one, two } = &mut siblings;
    let id = awaiting_copy(one, two);
    let mut conversation = fresh_conversation(two, one).await;
    let blob = seal_payload(two, &mut conversation, &OutgoingPayload::delivery_ack(&id));
    assert!(starts_session(&blob));

    assert_refused_whole(one, &blob, &id);

    assert_eq!(one.session_row_count(), 0, "no session was stored");
}

#[tokio::test]
async fn an_established_message_of_a_sibling_that_carries_an_acknowledgement_is_refused_whole() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one).await;
    open(&siblings.one, &first).unwrap();
    let reply = sibling_send(&siblings.one, &mut siblings.two)
        .await
        .unwrap();
    open(&siblings.two, &reply).unwrap();
    let Siblings { one, two } = &siblings;
    let id = awaiting_copy(one, two);
    let blob = seal_payload(
        two,
        &mut stored_conversation(two, one),
        &OutgoingPayload::delivery_ack(&id),
    );
    assert!(!starts_session(&blob));

    assert_refused_whole(one, &blob, &id);
}
