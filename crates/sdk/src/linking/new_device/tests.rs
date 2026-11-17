// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's linking against a scripted node and real keys, records and
//! libsignal sessions: the order of the steps, the cut-offs, the hard cap on a
//! suspend jump and the wipe of what the device made. The reply itself, the
//! `DeviceList` wait and the wipe after it run against a real node in
//! `tests/it/linking_new_device.rs`.

#![allow(
    clippy::unused_async_trait_impl,
    reason = "the scripted nodes implement async port methods that answer at once"
)]

mod judge;
mod linked;
mod off_the_worker;
mod paging;
mod refusal;
mod register_retry;
mod reply_envelope;
mod rotation;
mod safety_number;
mod scripted;
mod seal;
mod send;

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::clock::ManualClock;

use self::scripted::{CountingDrafter, NoNodes};
use super::*;
use crate::linking::{
    CarriedGrant, CodeOrigin, ExistingDevice, GrantSender,
    test_support::{
        Existing, ManualMonotonic, NewDevice, ScriptedConnector, manual_clock, millis_now,
        node_address, write_grant,
    },
};
use crate::profile::UserAuthorization;

/// A new device with a published invitation on a scripted node.
struct Scene {
    clock: Arc<ManualClock>,
    monotonic: Arc<ManualMonotonic>,
    existing: Existing,
    node: ScriptedConnector,
    linking: NewDeviceLinking<ScriptedConnector>,
}

async fn scene() -> Scene {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let placeholder = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (address, peer) = node_address();
    let connector = ScriptedConnector::serving(&peer, &placeholder.bundle);
    let node = connector.sibling();
    let monotonic = Arc::new(ManualMonotonic::stopped());
    let linking = NewDeviceLinking::publish(
        connector,
        &[address],
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
    )
    .await
    .expect("published");
    Scene {
        clock,
        monotonic,
        existing,
        node,
        linking,
    }
}

impl Scene {
    /// `existing` provisions the new device with one grant for its own mailbox,
    /// the way E9 does. Returns the safety number the existing device showed.
    async fn provision_from(&self, existing: &Existing) -> String {
        let mut device = ExistingDevice::new(
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::clone(&self.monotonic) as Arc<dyn MonotonicClock>,
        );
        let code = self.linking.code().expect("code").to_text();
        let offer = device
            .offer(&self.node, &code, CodeOrigin::Scanned)
            .await
            .expect("offer");
        let shown = offer.check_code().to_display_text();
        let confirmed = offer.confirm_displayed_match().expect("E8");
        let sender = GrantSender::of_device(
            &existing.account.account_id().expect("account id"),
            &existing.device_key.public_key().expect("public key"),
        );
        let grants = vec![CarriedGrant::new(sender, write_grant(b"public"))];
        let (_profile_directory, profile) = existing.profile();
        device
            .send(
                confirmed,
                UserAuthorization::for_test(&existing.account),
                &profile,
                &existing.own(),
                grants,
            )
            .await
            .expect("E9");
        shown
    }

    /// The provisioning of the scene's own existing device, accepted.
    async fn accepted() -> Self {
        let mut scene = scene().await;
        scene.provision_from(&scene.existing).await;
        assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
        scene
    }

    /// An accepted provisioning whose safety number the user confirmed.
    async fn confirmed() -> Self {
        let mut scene = Self::accepted().await;
        scene.linking.confirm_safety_number().expect("confirmed");
        scene
    }
}

fn addresses() -> NodeAddresses {
    NodeAddresses {
        own_node: "/ip4/127.0.0.1/tcp/1".to_owned(),
        reply_node: "/ip4/127.0.0.1/tcp/2".to_owned(),
        directory_nodes: vec!["/ip4/127.0.0.1/tcp/3".to_owned()],
    }
}

#[tokio::test]
async fn a_poll_of_an_empty_queue_keeps_the_invitation_waiting() {
    let mut scene = scene().await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn an_accepted_provisioning_holds_the_secrets_and_has_withdrawn_the_invitation() {
    let scene = Scene::accepted().await;
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    assert!(scene.linking.holds_secrets());
    assert_eq!(scene.linking.carried_grant_count(), 1);
    assert_eq!(scene.node.closed(), 1, "N7: closed at the acceptance");
    assert!(scene.linking.accepted().is_some());
}

#[tokio::test]
async fn the_reply_is_refused_before_the_safety_number_is_confirmed() {
    let mut scene = Scene::accepted().await;
    let drafter = CountingDrafter::default();
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .send_reply(&nodes, &drafter, &addresses())
        .await;
    assert!(matches!(outcome, Err(LinkingError::NotConfirmed)));
    assert_eq!(
        scene.node.closed(),
        1,
        "closed at the acceptance, not again"
    );
    assert_eq!(drafter.drafts(), 0, "no key is made");
    assert_eq!(nodes.connections(), 0, "no request leaves the device");
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
}

#[tokio::test]
async fn the_invitation_is_withdrawn_once_at_the_acceptance_whatever_the_reply_does() {
    let mut scene = Scene::confirmed().await;
    assert_eq!(scene.node.closed(), 1);
    let drafter = CountingDrafter::default();
    for _ in 0..2 {
        let outcome = scene
            .linking
            .send_reply(&NoNodes::default(), &drafter, &addresses())
            .await;
        assert!(matches!(outcome, Err(LinkingError::DeviceListUnavailable)));
    }
    assert_eq!(scene.node.closed(), 1, "a retry does not close again");
}

#[tokio::test]
async fn a_failed_r3_makes_no_keys_and_reaches_no_node_of_its_own() {
    let mut scene = Scene::confirmed().await;
    let drafter = CountingDrafter::default();
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .send_reply(&nodes, &drafter, &addresses())
        .await;
    assert!(matches!(outcome, Err(LinkingError::DeviceListUnavailable)));
    assert_eq!(drafter.drafts(), 0, "no key is made before R3 passed");
    assert_eq!(nodes.own_connections(), 0, "no mailbox is registered");
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
}

#[tokio::test]
async fn a_reply_exactly_at_the_cutoff_is_still_attempted() {
    let mut scene = Scene::confirmed().await;
    scene.monotonic.advance(REPLY_DEADLINE);
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .send_reply(&nodes, &CountingDrafter::default(), &addresses())
        .await;
    assert!(matches!(outcome, Err(LinkingError::DeviceListUnavailable)));
    assert_eq!(nodes.connections(), 1, "R3 was tried");
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
}

#[tokio::test]
async fn a_reply_after_the_cutoff_is_not_sent_and_wipes_everything() {
    let mut scene = Scene::confirmed().await;
    scene
        .monotonic
        .advance(REPLY_DEADLINE + Duration::from_nanos(1));
    let drafter = CountingDrafter::default();
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .send_reply(&nodes, &drafter, &addresses())
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::ReplyTooLate)));
    assert_eq!(drafter.drafts(), 0);
    assert_eq!(nodes.connections(), 0);
    assert_eq!(scene.node.closed(), 1, "withdrawn at the acceptance, once");
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert_eq!(scene.linking.carried_grant_count(), 0);
}

#[tokio::test]
async fn the_hard_cap_is_reported_before_the_cutoff_when_both_passed() {
    let mut scene = Scene::confirmed().await;
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    let drafter = CountingDrafter::default();
    let outcome = scene
        .linking
        .send_reply(&NoNodes::default(), &drafter, &addresses())
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Deadline)));
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn an_unconfirmed_provisioning_is_wiped_when_the_reply_could_no_longer_be_in_time() {
    let mut scene = Scene::accepted().await;
    scene.monotonic.advance(REPLY_DEADLINE);
    assert_eq!(
        scene.linking.expire_if_due().await,
        None,
        "10 min is in time"
    );
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
    scene.monotonic.advance(Duration::from_nanos(1));
    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::ReplyTooLate)
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn exactly_twelve_minutes_after_the_acceptance_is_the_hard_cap() {
    let mut scene = Scene::accepted().await;
    scene
        .monotonic
        .advance(NEW_DEVICE_WAIT.saturating_sub(Duration::from_nanos(1)));
    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::ReplyTooLate),
        "the reply is already late one nanosecond before the cap"
    );
    let mut scene = Scene::accepted().await;
    scene.monotonic.advance(NEW_DEVICE_WAIT);
    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::Deadline)
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
}

#[tokio::test]
async fn a_suspend_of_an_hour_ends_a_provisioning_nobody_confirmed() {
    let mut scene = Scene::accepted().await;
    // The device sleeps for an hour: the suspend-counting clock counts it.
    scene.monotonic.advance(Duration::from_hours(1));
    assert_eq!(
        scene.linking.expire_if_due().await,
        Some(WipeReason::Deadline)
    );
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert_eq!(scene.node.closed(), 1);
}

#[tokio::test]
async fn a_wall_clock_set_forward_does_not_move_the_wait() {
    let mut scene = Scene::accepted().await;
    scene.clock.advance(Duration::from_hours(5));
    assert_eq!(scene.linking.expire_if_due().await, None);
    assert_eq!(scene.linking.state(), LinkingState::Accepted);
}

#[tokio::test]
async fn cancelling_while_inviting_withdraws_the_invitation() {
    let mut scene = scene().await;
    scene.linking.cancel().await;
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert_eq!(scene.node.closed(), 1);
}

#[tokio::test]
async fn two_accounts_answering_close_the_invitation_and_accept_neither() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    let other = Existing::with_seed(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
        scene.clock.as_ref(),
    );
    scene.provision_from(&other).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert_eq!(scene.node.closed(), 1);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn the_steps_after_the_acceptance_are_refused_before_it() {
    let mut scene = scene().await;
    assert!(matches!(
        scene.linking.confirm_safety_number(),
        Err(LinkingError::NewDeviceOutOfOrder)
    ));
    let drafter = CountingDrafter::default();
    let outcome = scene
        .linking
        .send_reply(&NoNodes::default(), &drafter, &addresses())
        .await;
    assert!(matches!(outcome, Err(LinkingError::NewDeviceOutOfOrder)));
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
}

#[tokio::test]
async fn the_code_is_not_given_after_the_acceptance() {
    let scene = Scene::accepted().await;
    assert!(matches!(
        scene.linking.code(),
        Err(LinkingError::NewDeviceOutOfOrder)
    ));
}

#[tokio::test]
async fn the_cancel_handle_is_seen_by_every_clone() {
    let scene = scene().await;
    let handle = scene.linking.cancel_handle();
    let other = handle.clone();
    assert!(!other.is_cancelled());
    handle.cancel();
    assert!(other.is_cancelled());
}

/// The decided times of ADR 0025 LV10 and LV12, as literal seconds: the reply is
/// in time up to and including 10 minutes after the acceptance, the device gives
/// up from 12 minutes on, and the reply deadline comes first.
#[tokio::test]
async fn the_new_device_gives_up_at_twelve_minutes_and_the_reply_deadline_is_ten() {
    let (late, over) = (Some(WipeReason::ReplyTooLate), Some(WipeReason::Deadline));
    for (seconds, expected) in [
        (599, None),
        (600, None),
        (601, late),
        (719, late),
        (720, over),
    ] {
        let mut scene = Scene::accepted().await;
        scene.monotonic.advance(Duration::from_secs(seconds));
        assert_eq!(scene.linking.expire_if_due().await, expected, "{seconds} s");
    }
}

#[tokio::test]
async fn a_cancel_before_the_reply_makes_no_key_and_sends_nothing() {
    let mut scene = Scene::confirmed().await;
    scene.linking.cancel_handle().cancel();
    let drafter = CountingDrafter::default();
    let nodes = NoNodes::default();
    let outcome = scene
        .linking
        .send_reply(&nodes, &drafter, &addresses())
        .await;
    assert_eq!(outcome, Ok(ReplyOutcome::Wiped(WipeReason::Cancelled)));
    assert_eq!(drafter.drafts(), 0);
    assert_eq!(nodes.connections(), 0);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
}

#[tokio::test]
async fn a_cancel_while_polling_wipes_and_polls_no_more() {
    let mut scene = scene().await;
    scene.linking.cancel_handle().cancel();
    assert_eq!(scene.linking.poll().await, Ok(Watch::Cancelled));
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert_eq!(scene.node.closed(), 1, "the open invitation is withdrawn");
    assert_eq!(
        scene.linking.poll().await,
        Err(LinkingError::NewDeviceOutOfOrder)
    );
}

#[tokio::test]
async fn a_cancel_with_a_provisioning_waiting_in_the_queue_accepts_nothing() {
    let mut scene = scene().await;
    scene.provision_from(&scene.existing).await;
    scene.linking.cancel_handle().cancel();
    assert_eq!(scene.linking.poll().await, Ok(Watch::Cancelled));
    assert!(!scene.linking.holds_secrets());
    assert!(scene.linking.accepted().is_none());
}
