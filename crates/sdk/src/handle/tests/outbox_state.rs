// SPDX-License-Identifier: AGPL-3.0-only
//! `Handle::outbox_state` reads a copy by its id alone: the state stays readable when the account
//! the copy was queued for is no contact of the profile, which is where the read by the holder of
//! the device id of today found nothing (the same read after a revocation is in `pigeon-store` and
//! in the sessions tests of the profile).

use std::sync::Arc;

use pigeon_core::outbox::state::{DeliveryState as CoreState, DropReason};
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{runtime, track, within},
    net::{Net, Script},
};
use crate::{
    DeliveryState,
    handle::{Handle, HandleLimits},
    messenger::MessageId,
    profile::{CopyRoute, QueueCopy, devices::own_observation::tests::Scene},
};

#[tokio::test]
async fn a_dropped_copy_of_an_account_that_is_no_contact_reads_as_dropped_not_as_none() {
    within(async {
        let scene = Scene::new();
        scene.baseline();
        let device = scene
            .profile
            .published_records_crypto(&scene.account_id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(scene.own_id())
            .unwrap();
        let queued_at = scene.profile.outbox_now().unwrap();
        let copy = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        scene
            .profile
            .queue_copy_for_tests(&device, &copy, &[7; 100], queued_at)
            .unwrap();
        let address = SessionRecordAddress::of(&device).unwrap();
        scene
            .profile
            .drop_queued_for_address(&address, DropReason::Revoked)
            .unwrap();
        let id = MessageId::from_bytes(*copy.id.as_bytes());
        let profile = scene.profile;
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            move || Ok(profile),
        )
        .await
        .unwrap();
        track(&handle);

        let state = handle.outbox_state(id).await.unwrap();

        assert_eq!(
            state,
            Some(DeliveryState::from_core(CoreState::Dropped(
                DropReason::Revoked
            )))
        );
    })
    .await;
}
