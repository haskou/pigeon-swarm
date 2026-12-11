// SPDX-License-Identifier: AGPL-3.0-only
//! The grant-only control message of a device (ADR 0021 section 2.5, way 2): sealed through the
//! one send path of `device_send` so rule R4 and the send gate apply, which is why it lives in the
//! sessions domain and not with the grants of `devices`.

use std::sync::Arc;

use pigeon_crypto::{account::AccountId, clock::Clock};

use super::QueueCopy;
use crate::profile::devices::grants::send::{PeerDevice, SendContent};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{GrantRefusal, SdkError},
    identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId},
    port::DirectoryNode,
    profile::Profile,
    size_class::SizeClass as SdkSizeClass,
};

impl Profile {
    /// Seals a grant-only control message for device `device_id` of `peer` (ADR
    /// 0021 section 2.5, way 2) through the one send path, so rule R4 and the
    /// send gate apply; the session does not move when no grant may go.
    ///
    /// # Errors
    /// `GrantNotSent` (nothing sealed), those of the seal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub(crate) async fn seal_grant_only_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: SdkDeviceId,
        network: &SdkNetworkId,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
        queue: Option<&QueueCopy>,
    ) -> Result<Vec<u8>, SdkError> {
        let (device_id, network, class) =
            (device_id.to_crypto(), network.as_proto(), class.to_core());
        if let Err(refusal) = self.held_contact_grant_refusal(peer, network)? {
            return Err(SdkError::GrantNotSent(GrantRefusal::from_core(refusal)));
        }
        self.seal_content_for_device(
            account,
            directory,
            PeerDevice { peer, device_id },
            &SendContent::grant_only(network, class),
            clock,
            queue,
        )
        .await
    }
}
