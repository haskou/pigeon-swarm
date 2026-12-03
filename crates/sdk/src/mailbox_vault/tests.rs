// SPDX-License-Identifier: AGPL-3.0-only
//! The revoke rotation: the new write key of a round, the move of the mailbox to version + 1 and
//! the link of the round to that version are one transaction (`rotate_mailbox_for_round`, through
//! `Profile::round_mailbox`; spec section 4.5.7; row W5 of section 3.2.1). When the store refuses
//! the link, nothing of the rotation is left: the mailbox keeps its version and its write key. A
//! real profile on a `SQLCipher` file with really signed own lists; nothing is a double.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::time::Duration;

use pigeon_core::rotation::rounds::DueRound;
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{OwnDeviceError, StoreError},
    own_mailboxes::OwnMailbox,
};

use super::MailboxVault as _;
use crate::{
    error::{SdkError, StoreCause},
    profile::devices::own_observation::tests::{Scene, device, new_key},
};

/// Past every deadline the delay can draw (spec section 4.5.7, Q12).
const PAST_EVERY_DEADLINE: Duration = Duration::from_secs(48 * 3_600 + 1);

/// The scene's mailbox in `public` with a round that is due and handed out.
pub(crate) fn handed_out_round() -> (Scene, DueRound) {
    let scene = Scene::new();
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    devices.revoke(&sibling).unwrap();
    scene.receive(&scene.list(3, &devices)).unwrap();
    scene.clock.advance(PAST_EVERY_DEADLINE);
    let mut due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1);
    (scene, due.remove(0))
}

pub(crate) fn mailbox(scene: &Scene) -> OwnMailbox {
    scene
        .profile
        .load(&SdkNetworkId::from_proto(
            NetworkId::new(b"public".to_vec()).unwrap(),
        ))
        .unwrap()
        .unwrap()
}

pub(crate) fn write_key_of(mailbox: &OwnMailbox) -> MailboxWritePublicKey {
    MailboxWriteKey::public_key(mailbox.write_key()).unwrap()
}

#[test]
fn a_second_link_of_a_round_rolls_its_new_version_and_its_new_key_back() {
    let (scene, round) = handed_out_round();
    let linked = scene
        .profile
        .round_mailbox(&round, &scene.clock)
        .unwrap()
        .expect("the mailbox");
    assert_eq!(linked.registration_version(), 2);

    // The round as it was handed out before its link: the rotation runs again
    // and the store refuses the second link inside the same transaction.
    let refused = scene.profile.round_mailbox(&round, &scene.clock);

    assert_eq!(
        refused.map(|mailbox| mailbox.map(|held| held.registration_version())),
        Err(SdkError::Store(StoreCause(StoreError::OwnDevice(
            OwnDeviceError::RotationLinkRefused
        ))))
    );
    let after = mailbox(&scene);
    assert_eq!(after.registration_version(), 2, "no third version");
    assert_eq!(
        write_key_of(&after),
        write_key_of(&linked),
        "the key of version 2 still loads"
    );
}

#[test]
fn a_link_to_a_round_the_store_no_longer_holds_rolls_the_new_key_back() {
    let (scene, round) = handed_out_round();
    let before = mailbox(&scene);
    // The round as it was handed out: its rotation makes the key, and the
    // store finds no sealed round to link inside the same transaction.
    let handed_out_again = scene.profile.due_rotation_rounds().unwrap().remove(0);
    scene.profile.complete_rotation_round(round).unwrap();

    let refused = scene.profile.round_mailbox(&handed_out_again, &scene.clock);

    assert_eq!(
        refused.map(|mailbox| mailbox.map(|held| held.registration_version())),
        Err(SdkError::Store(StoreCause(StoreError::OwnDevice(
            OwnDeviceError::RotationRoundUnknown
        ))))
    );
    let after = mailbox(&scene);
    assert_eq!(
        after.registration_version(),
        before.registration_version(),
        "the mailbox keeps its version"
    );
    assert_eq!(
        write_key_of(&after),
        write_key_of(&before),
        "the old write key still loads"
    );
}
