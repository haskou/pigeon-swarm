// SPDX-License-Identifier: AGPL-3.0-only
//! What an [`OwnIntroQueue`] names, and what it does not implement. The queue
//! holds the account id and the device id of one profile and no key (the proofs
//! are signed by the `IntroSigner` that goes with it, tested in
//! `profile::capability::device_signer`). The compiler answers, not a reading of
//! the source: an implementation in any module or crate of the build shows here.

use std::fmt;

use super::OwnIntroQueue;
use crate::profile::{capability::tests::assert_not_impl, devices::own_observation::tests::Scene};

assert_not_impl!(OwnIntroQueue, Clone);
assert_not_impl!(OwnIntroQueue, Copy);
assert_not_impl!(OwnIntroQueue, Default);
assert_not_impl!(OwnIntroQueue, fmt::Debug);
assert_not_impl!(OwnIntroQueue, fmt::Display);
assert_not_impl!(OwnIntroQueue, serde::Serialize);
assert_not_impl!(OwnIntroQueue, serde::de::DeserializeOwned);

#[test]
fn the_queue_of_a_profile_names_its_account_and_its_device() {
    let scene = Scene::new();

    let queue = OwnIntroQueue::of(&scene.profile);

    assert_eq!(*queue.account_id(), scene.account_id());
    assert_eq!(queue.device_id(), scene.own_id());
}
