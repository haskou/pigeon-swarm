// SPDX-License-Identifier: AGPL-3.0-only
//! A device whose own key is revoked is a removed device and not a remaining
//! one (spec section 4.5.7, "Rules of the pending mark"; ADR 0027 sections 2.4
//! and 2.8 point 4; rows W11 and D16): it rotates nothing, and it sends nothing
//! (the `SendPermit` refusal of PS-1114).

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

use super::{AFTER_EVERY_DEADLINE, SEED_B, outcomes, scene::Scene};
use crate::{
    error::SdkError,
    messenger::{PendingStep, RoundOutcome},
};

/// A scene with a mark whose deadline passed and then the removal of this
/// device by a list the device observed.
fn removed_scene() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.remove_this_device();
    scene
}

#[tokio::test]
async fn a_device_whose_own_key_is_revoked_rotates_nothing() {
    let scene = removed_scene();
    let before = scene.mailbox();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), Vec::new(), "no round runs");
    let after = scene.mailbox();
    assert_eq!(after.registration_version(), before.registration_version());
    assert_eq!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        MailboxWriteKey::public_key(before.write_key()).unwrap(),
        "the write key did not change"
    );
    assert_eq!(scene.mesh.registered_versions(), Vec::<u64>::new());
}

#[tokio::test]
async fn a_removed_device_sends_nothing_and_asks_no_node() {
    let scene = removed_scene();

    let run = scene.run().await;

    assert_eq!(run.report, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(scene.mesh.connections(), 0, "no connection of any class");
    assert_eq!(run.queue.batches(), 0);
}

#[tokio::test]
async fn a_device_removed_after_its_registration_queues_no_grant_only_message() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.mesh.take_directory_down();
    let first = scene.run().await;
    assert_eq!(
        outcomes(&first),
        vec![RoundOutcome::Pending(PendingStep::GrantMessages)]
    );
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    scene.remove_this_device();
    scene.mesh.bring_directory_up();

    let second = scene.run().await;

    assert_eq!(second.report, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(second.queue.batches(), 0);
    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "nothing more is registered"
    );
}
