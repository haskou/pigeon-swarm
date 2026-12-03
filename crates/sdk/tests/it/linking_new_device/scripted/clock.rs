// SPDX-License-Identifier: AGPL-3.0-only
//! The waits of the new device on a clock moved by hand: the 12 minutes of the
//! linking and the 10 minutes of the reply (ADR 0025 LV10 and LV12) do not run
//! in real time, and the wall clock does not move them.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::clock::ManualClock;
use pigeon_sdk::linking::{LinkingState, NewDeviceLinking, Watch, WipeReason};

use super::{
    Existing, ManualMonotonic, NewDevice, ScriptedConnector, manual_clock, millis_now, node_address,
};
use crate::support::{CONFIRMATION_PASSWORD, LinkingHolder};

mod no_file;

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
    scene_of(clock, existing).await
}

/// As [`scene`], for an existing device made by the caller.
async fn scene_of(clock: Arc<ManualClock>, existing: Existing) -> Scene {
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
    /// `existing` provisions the new device the way E9 does, with no grant.
    async fn provision_from(&self, existing: &Existing) {
        let device = LinkingHolder::new(
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::clone(&self.monotonic) as Arc<dyn MonotonicClock>,
        );
        let code = self.linking.code().expect("code").to_text();
        let mut guard = device.lock().await;
        let offer = guard.offer(&self.node, &code).await.expect("offer");
        let confirmed = offer.confirm_displayed_match();
        let authorization = existing
            .profile()
            .authorize(CONFIRMATION_PASSWORD)
            .expect("authorization");
        guard
            .send(
                confirmed,
                authorization,
                existing.profile(),
                &existing.own(),
                vec![],
            )
            .await
            .expect("E9");
    }

    /// The provisioning of the scene's own existing device, accepted.
    async fn accepted() -> Self {
        Self::accept(scene().await).await
    }

    /// As [`Scene::accepted`], for a scene the caller made.
    async fn accept(mut scene: Self) -> Self {
        scene.provision_from(&scene.existing).await;
        assert_eq!(scene.linking.poll().await, Ok(Watch::Accepted));
        scene
    }
}

#[tokio::test]
async fn a_poll_of_an_empty_queue_keeps_the_invitation_waiting() {
    let mut scene = scene().await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::Waiting));
    assert_eq!(scene.linking.state(), LinkingState::Inviting);
    assert!(!scene.linking.holds_secrets());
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
        pigeon_crypto::mothers::provisioning_b(),
        scene.clock.as_ref(),
    );
    scene.provision_from(&other).await;
    assert_eq!(scene.linking.poll().await, Ok(Watch::AnotherDeviceAnswered));
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert_eq!(scene.node.closed(), 1);
    assert!(!scene.linking.holds_secrets());
}
