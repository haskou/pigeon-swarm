// SPDX-License-Identifier: AGPL-3.0-only
//! Row W10, first check: a message to the own account is refused before any
//! request, on every path (spec section 3.8.11, "Kind"). The sibling step is
//! the one sender to an own device.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_crypto::device::DeviceId;

use super::scene::{Household, clock, public};
use crate::{directory::DirectoryClient, error::SdkError, port::DirectoryConnector as _};

#[tokio::test]
async fn a_grant_only_message_to_the_own_account_is_refused_before_any_directory_request() {
    let home = Household::new(2);
    let rotating = home.rotating();
    rotating
        .profile
        .add_correspondent_crypto(&home.account_id())
        .unwrap();
    let handle = rotating.profile.device_account().unwrap();
    let mut directory = DirectoryClient::new(
        home.mesh
            .connect_directory(crate::port::NetworkEntry::public(), "class-n-node")
            .await
            .unwrap(),
    );

    let refused = rotating
        .profile
        .seal_grant_only_for_device(
            &handle,
            &mut directory,
            &home.account_id(),
            SdkDeviceId::from_crypto(DeviceId::new(2).unwrap()),
            &SdkNetworkId::from_proto(public()),
            SdkSizeClass::IntroQueue,
            clock(),
            None,
        )
        .await;

    assert_eq!(refused.err(), Some(SdkError::OwnListAsContactList));
    assert_eq!(home.mesh.asks().len(), 0, "no directory request");
    assert_eq!(home.bundle_fetches_of(2), 0, "no bundle, no prekey");
}
