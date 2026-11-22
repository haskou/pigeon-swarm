// SPDX-License-Identifier: AGPL-3.0-only
//! The check code the new device shows beside its code (spec section 3.2,
//! step 1: computed from its own key): the same 80 bits the existing device
//! computes from the bundle it fetched for that code (ADR 0025 section 2.7,
//! E8), shown exactly while the code is, and the new value after a restart.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::*;
use crate::error::TransportError;

impl Scene {
    /// The check code an existing device shows for the code this linking
    /// shows now, from the bundle it fetches for it.
    async fn check_code_of_the_offer(&self) -> CheckCode {
        let mut device = ExistingDevice::new(
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::clone(&self.monotonic) as Arc<dyn MonotonicClock>,
        );
        let code = self.linking.code().expect("code").to_text();
        let offer = device
            .offer(&self.node, &code, CodeOrigin::Pasted)
            .await
            .expect("E1 to E7");
        offer.check_code().clone()
    }
}

#[tokio::test]
async fn the_check_code_is_the_one_an_existing_device_shows_for_the_same_code() {
    let scene = scene().await;

    let shown = scene.linking.check_code().expect("shown while inviting");

    assert_eq!(shown, scene.check_code_of_the_offer().await);
}

#[tokio::test]
async fn after_a_restart_the_check_code_is_the_one_of_the_new_code() {
    let mut scene = scene().await;
    let before = scene.linking.check_code().expect("first check code");
    scene
        .node
        .fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    assert_eq!(scene.linking.poll().await, Ok(Watch::Restarted));

    let after = scene
        .linking
        .check_code()
        .expect("check code of the new code");

    assert_ne!(after, before, "a restart makes a new temporary identity");
    assert_eq!(after, scene.check_code_of_the_offer().await);
}

#[tokio::test]
async fn no_check_code_is_shown_once_the_code_has_expired() {
    let scene = scene().await;
    scene.clock.advance(crate::linking::INVITATION_LIFETIME);

    assert_eq!(scene.linking.check_code(), Err(LinkingError::CodeExpired));
}

#[tokio::test]
async fn no_check_code_is_shown_after_the_acceptance() {
    let scene = Scene::accepted().await;

    assert_eq!(
        scene.linking.check_code(),
        Err(LinkingError::NewDeviceOutOfOrder)
    );
}
