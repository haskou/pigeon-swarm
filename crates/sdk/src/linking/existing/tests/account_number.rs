// SPDX-License-Identifier: AGPL-3.0-only
//! The account number of the existing device at step 3 (spec sections 3.2 and
//! 3.6.4; ADR 0025 section 2.8.4): the check code of the device's own account,
//! shown only while a linking is pending, and never the step-2 check code of
//! the temporary account.

use std::time::Duration;

use super::{CodeOrigin, PENDING_LINKING_TIMEOUT, scene};
use crate::linking_code::CheckCode;

#[tokio::test]
async fn the_pending_linking_shows_the_own_account_number() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    let own_account = scene.existing.account.account_id().expect("account id");
    let pending = scene.device.pending().expect("pending");
    assert_eq!(pending.account_number(), CheckCode::of(&own_account));
    assert_eq!(
        pending.account_number(),
        CheckCode::of(pending.authorized_for().0),
        "the account the provisioning was sent for"
    );
}

#[tokio::test]
async fn the_pending_account_number_is_not_the_step_two_check_code() {
    let mut scene = scene();
    let offer = scene
        .device
        .offer(&scene.connector, &scene.code, CodeOrigin::Pasted)
        .await
        .expect("offer");
    let step_two = offer.check_code().clone();
    let confirmed = offer
        .confirm_typed(&step_two.to_display_text())
        .expect("confirmed");
    scene
        .device
        .send(
            confirmed,
            crate::profile::UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await
        .expect("sent");
    let pending = scene.device.pending().expect("pending");
    let number = pending.account_number();
    assert_ne!(number, step_two);
    assert!(!number.matches(&step_two.to_display_text()));
}

#[tokio::test]
async fn no_pending_linking_and_no_account_number_before_the_provisioning_is_sent() {
    let mut scene = scene();
    let _confirmed = scene.confirmed().await;
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn no_account_number_after_the_pending_timeout() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert!(scene.device.pending().is_none(), "over at 10 minutes");
    scene.monotonic.advance(Duration::from_secs(1));
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn no_account_number_after_the_user_says_the_numbers_differ() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    assert!(scene.device.pending().is_some());
    scene.device.cancel_pending();
    assert!(scene.device.pending().is_none());
}
