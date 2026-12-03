// SPDX-License-Identifier: AGPL-3.0-only
//! The product queue of the rotation, `RotationGrantDelivery`, behind a
//! whole run (spec section 4.5.7, "The mark is cleared when the node accepted
//! version + 1 and the grant-only messages are queued"; rows W8 and W10; ADR
//! 0021 sections 2.5 and 2.7). A device this account holds a grant of gets a
//! `Put`; with no grant, or a `Put` the node answers `DENIED`, the message goes
//! to its intro queue. A node that refuses one device, on the `Put` with
//! another code than `DENIED` or on the intro route (one refusing intro node
//! beside a silent one included), passes that device over and the round
//! completes; a node that does not answer, on the `Put` or on the intro route,
//! leaves the round waiting for its messages.

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, DeviceId as SdkDeviceId,
    NetworkId as SdkNetworkId,
};
use pigeon_crypto::{device::DeviceId, mothers};
use pigeon_proto::mailbox_v1::ErrorCode;

use super::people::{Correspondent, PUBLIC, Rotating, outcomes, roles};
use crate::test_network::network;
use crate::{
    contact_card::CardNodes,
    error::{IntroSendError, SdkError, TransportError},
    linking::{GrantSender, test_support::received_write_grant},
    messenger::{
        Delivery, DeviceUnreachable, PendingStep, RotationGrantDelivery, RotationRunReport,
        RoundOutcome,
    },
};

pub(super) const MESSAGES_WAIT: RoundOutcome = RoundOutcome::Pending(PendingStep::GrantMessages);

/// A due round and one accepted correspondent of `device_count` devices.
pub(super) fn due_with_correspondent(device_count: u8) -> (Rotating, Correspondent) {
    let mut rotating = Rotating::new();
    let correspondent = Correspondent::new(&rotating, mothers::provisioning_b(), device_count);
    rotating.befriend(&correspondent);
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    (rotating, correspondent)
}

/// One run that delivers through the product queue.
pub(super) async fn run_delivering(rotating: &Rotating) -> Result<RotationRunReport, SdkError> {
    let messenger = rotating.messenger();
    let queue = RotationGrantDelivery::new(&messenger, &roles());
    messenger
        .run_due_rotations(&SdkNetworkId::from_proto(network(PUBLIC)), &roles(), &queue)
        .await
}

/// The rotating device holds a grant from device 1 of `correspondent` for its
/// mailbox in `public`, as if that device had sent it.
pub(super) fn hold_a_grant_from_device_one(rotating: &Rotating, correspondent: &Correspondent) {
    rotating
        .scene
        .profile
        .store_linked_device_grants(
            &GrantSender::of_device(
                &correspondent.id(),
                &SdkDeviceAuthPublicKey::from_crypto(correspondent.key(1)),
            ),
            &[received_write_grant(b"public")],
            &correspondent.key(1),
        )
        .unwrap();
}

#[tokio::test]
async fn with_no_grant_held_the_message_goes_to_the_intro_queue_and_the_round_completes() {
    let (rotating, correspondent) = due_with_correspondent(1);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.put_mailboxes(),
        Vec::new(),
        "no grant, no put"
    );
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(*correspondent.id().as_bytes(), 1)]
    );
}

#[tokio::test]
async fn with_a_grant_held_the_message_is_put_into_that_mailbox_and_not_sent_to_the_intro_queue() {
    let (rotating, correspondent) = due_with_correspondent(1);
    hold_a_grant_from_device_one(&rotating, &correspondent);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.put_mailboxes(),
        vec![*received_write_grant(b"public").mailbox_id()]
    );
    assert_eq!(rotating.nodes.intro_recipients(), Vec::new());
}

#[tokio::test]
async fn a_denied_put_sends_the_message_to_the_intro_queue_and_the_round_completes() {
    let (rotating, correspondent) = due_with_correspondent(1);
    hold_a_grant_from_device_one(&rotating, &correspondent);
    rotating
        .nodes
        .answer_puts([Err(TransportError::Rejected(ErrorCode::Denied))]);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.put_mailboxes().len(), 1, "one put, no retry");
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(*correspondent.id().as_bytes(), 1)]
    );
}

#[tokio::test]
async fn a_device_the_node_refuses_is_passed_over_and_the_others_still_get_their_message() {
    let (rotating, correspondent) = due_with_correspondent(2);
    rotating
        .nodes
        .answer_intros([Err(IntroSendError::TicketRefused)]);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(*correspondent.id().as_bytes(), 2)],
        "device 1 was refused, device 2 got its message"
    );
}

#[tokio::test]
async fn a_put_the_node_refuses_with_another_code_than_denied_passes_the_device_over() {
    let (rotating, correspondent) = due_with_correspondent(1);
    hold_a_grant_from_device_one(&rotating, &correspondent);
    rotating
        .nodes
        .answer_puts([Err(TransportError::Rejected(ErrorCode::QuotaExceeded))]);

    let report = run_delivering(&rotating).await;

    assert_eq!(
        outcomes(&report),
        vec![RoundOutcome::Completed],
        "a refusal is an answer: the device is passed over, the round does not wait"
    );
    assert_eq!(rotating.nodes.put_mailboxes().len(), 1, "one put, no retry");
    assert_eq!(
        rotating.nodes.intro_recipients(),
        Vec::new(),
        "only a `DENIED` goes on to the intro queue"
    );
}

#[tokio::test]
async fn a_put_the_node_does_not_answer_leaves_the_round_waiting_for_its_messages() {
    let (rotating, correspondent) = due_with_correspondent(1);
    hold_a_grant_from_device_one(&rotating, &correspondent);
    rotating.nodes.answer_puts([Err(TransportError::TimedOut)]);

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![MESSAGES_WAIT]);
    assert_eq!(rotating.links(), vec![Some(2)], "the round stays due");

    let report = run_delivering(&rotating).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.put_mailboxes().len(), 2, "sent again");
    assert_eq!(rotating.nodes.registrations_sent(), vec![2], "one version");
}

#[tokio::test]
async fn an_intro_route_no_node_answers_leaves_the_round_waiting_for_its_messages() {
    let (rotating, _correspondent) = due_with_correspondent(1);
    // The run seals on its one directory connection; the intro route of the
    // queue then finds no node that answers.
    rotating.nodes.take_directory_down_after(1);

    let report = run_delivering(&rotating).await;

    assert_eq!(
        outcomes(&report),
        vec![MESSAGES_WAIT],
        "a message no node took is not queued, so the round is not complete"
    );
    assert_eq!(rotating.links(), vec![Some(2)], "the round stays due");
}

#[tokio::test]
async fn an_intro_route_with_one_refusing_and_one_silent_node_makes_the_device_unreachable() {
    let (rotating, correspondent) = due_with_correspondent(1);
    rotating
        .nodes
        .answer_intros([Err(IntroSendError::QueueFull)]);
    rotating.nodes.silence("silent-node");
    let messenger = rotating.messenger();
    let addresses = ["mailbox-node", "refusing-node", "silent-node"];
    let device = DeviceId::new(1).unwrap();

    let delivery = messenger
        .deliver_sealed_grant(
            &CardNodes::of(&addresses).unwrap(),
            &correspondent.id(),
            device,
            &network(PUBLIC),
            b"no grant is held: the intro queue seals its own blob".to_vec(),
        )
        .await;

    assert_eq!(
        delivery,
        Ok(Delivery::Unreachable(DeviceUnreachable {
            device: SdkDeviceId::from_crypto(device)
        })),
        "a node refused: a later try would be refused again, so the round must not wait"
    );
    assert_eq!(rotating.nodes.intro_recipients(), Vec::new());
}
