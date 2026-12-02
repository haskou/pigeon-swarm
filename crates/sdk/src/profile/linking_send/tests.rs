// SPDX-License-Identifier: AGPL-3.0-only
//! The own write grants of a profile, as `Profile::send_linking` hands them to
//! the provisioning (spec section 3.8.7: the existing device's own grants are
//! entries whose sender is itself). A real profile on a `SQLCipher` file with a
//! real mailbox; nothing is a double. The send itself, with the node, is in
//! `tests/it/linking_from_profile.rs`.

mod refusals;

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::identifiers::NetworkId as SdkNetworkId;

use crate::linking::GrantSender;
use crate::profile::devices::own_observation::tests::Scene;

/// A profile that holds a mailbox in a network gives one grant for it,
/// under the sender the caller names; an empty list would send a new device
/// with no way to write to the mailboxes of its account.
#[test]
fn a_profile_with_one_mailbox_gives_one_own_grant_for_its_network_under_the_sender() {
    let scene = Scene::new();
    scene.baseline();
    let sender = GrantSender::of_device(
        &scene.account_id(),
        &SdkDeviceAuthPublicKey::from_crypto(
            scene.profile.device().auth_key().public_key().unwrap(),
        ),
    );

    let grants = scene.profile.own_write_grants(sender).unwrap();

    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].network_id(),
        SdkNetworkId::new(b"public".to_vec()).unwrap()
    );
    assert_eq!(grants[0].sender(), &sender);
    assert!(grants[0].received_grant().is_none(), "an own grant");
}
