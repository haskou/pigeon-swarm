// SPDX-License-Identifier: AGPL-3.0-only
//! The view of the linking in progress, on a profile that holds a pending linking (the scene of the
//! existing-device tests): each flag is shown as the state holds it, with the two flags set apart
//! so that a swap fails, and `cancel_linking` ends the linking it shows.

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{runtime, track, within},
    net::{Net, Script},
};
use crate::{
    Profile,
    handle::{Handle, HandleLimits},
    linking::{ProfileHold, Scene},
    linking_code::CheckCode,
    test_seed::permanent_key,
};

/// What a scene's linking state shows before the handle sees it.
struct Pending {
    handle: Handle,
    account_number: CheckCode,
    _hold: ProfileHold,
}

/// A handle over the profile of `scene`, whose one linking state is the scene's pending linking.
async fn over(mut scene: Scene) -> Pending {
    let account_number = scene.device.pending().unwrap().account_number();
    scene.share_device();
    let (profile, hold) = scene.into_profile();
    let handle = Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Script::new()),
        move || -> Result<Profile, crate::ProfileError> { Ok(profile) },
    )
    .await
    .unwrap();
    track(&handle);
    Pending {
        handle,
        account_number,
        _hold: hold,
    }
}

#[tokio::test]
async fn a_pending_linking_shows_its_account_number_and_neither_flag_before_anything_happened() {
    Box::pin(within(async {
        let pending = over(Box::pin(Scene::linking(Vec::new())).await).await;

        let status = pending.handle.linking_status().await.unwrap().unwrap();

        assert_eq!(status.account_number(), &pending.account_number);
        assert!(!status.account_number_confirmed());
        assert!(!status.holds_reply());
    }))
    .await;
}

#[tokio::test]
async fn the_confirmed_flag_is_shown_when_the_user_confirmed_and_no_reply_is_held() {
    Box::pin(within(async {
        let mut scene = Box::pin(Scene::linking(Vec::new())).await;
        scene.device.pending().unwrap().confirm_account_number();
        let pending = over(scene).await;

        let status = pending.handle.linking_status().await.unwrap().unwrap();

        assert!(status.account_number_confirmed());
        assert!(!status.holds_reply(), "the two flags are not swapped");
    }))
    .await;
}

#[tokio::test]
async fn the_held_reply_flag_is_shown_when_a_reply_is_held_and_the_user_has_not_confirmed() {
    Box::pin(within(async {
        let mut scene = Box::pin(Scene::linking(Vec::new())).await;
        let blob = scene.confirmed_blob(&permanent_key(), &[]);
        scene.device.handle_reply_blob(&blob).unwrap();
        let pending = over(scene).await;

        let status = pending.handle.linking_status().await.unwrap().unwrap();

        assert!(status.holds_reply());
        assert!(
            !status.account_number_confirmed(),
            "the two flags are not swapped"
        );
    }))
    .await;
}

#[tokio::test]
async fn cancel_linking_ends_the_pending_linking_it_shows() {
    Box::pin(within(async {
        let pending = over(Box::pin(Scene::linking(Vec::new())).await).await;
        assert!(pending.handle.linking_status().await.unwrap().is_some());

        pending.handle.cancel_linking().await.unwrap();

        assert!(pending.handle.linking_status().await.unwrap().is_none());
    }))
    .await;
}
