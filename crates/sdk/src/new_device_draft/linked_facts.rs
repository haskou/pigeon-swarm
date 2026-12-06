// SPDX-License-Identifier: AGPL-3.0-only
//! What the verified linking states about the activation (ADR 0025 section
//! 2.8.5): the facts [`MemoryDrafter::activate`](super::MemoryDrafter::activate)
//! checks the draft against and writes the profile from.

use pigeon_core::linking::payload::ReceivedCarriedGrant;
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    device::DeviceId,
    device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey},
    identity_records::device_list::VerifiedDeviceList,
    seed::Seed,
};
use pigeon_proto::identity_records::NetworkId;

use crate::{linking::Linked, profile::activation_records::ActivationRecords};

/// What the verified linking states about the activation. Built from a
/// [`Linked`] only (outside the tests of this module).
pub(crate) struct LinkedFacts<'a> {
    pub(crate) seed: &'a Seed,
    pub(crate) device_id: DeviceId,
    /// The device key of the draft the linking holds.
    pub(crate) offered_key: DeviceAuthPublicKey,
    /// The key the verified listing has active at `device_id`, if any.
    pub(crate) listed_key: Option<DeviceAuthPublicKey>,
    /// The grants the provisioning carried.
    pub(crate) grants: &'a [ReceivedCarriedGrant],
    /// The accepted correspondents the provisioning carried (ADR 0025 section
    /// 2.8.2): stored with the grants, in the activation transaction.
    pub(crate) correspondents: &'a [[u8; ACCOUNT_ID_LEN]],
    /// The networks of the account's `IdentityDoc` of the provisioning.
    pub(crate) networks: &'a [NetworkId],
    /// The version of the `DeviceList` that listed the device.
    pub(crate) listed_version: u64,
    /// The `DeviceList` of the provisioning frame, verified at N2: the first
    /// observed set of the profile (ADR 0027 section 2.6).
    pub(crate) provisioning_list: &'a VerifiedDeviceList,
    /// The `DeviceList` that lists the device, observed at activation with the
    /// device's own key as the exempt listing.
    pub(crate) activation_list: &'a VerifiedDeviceList,
    /// The signed `IdentityDoc` of the provisioning frame, exactly as received
    /// (N2): the first of the device's own records.
    pub(crate) identity_doc_bytes: &'a [u8],
    /// The signed bytes of `activation_list`, exactly as the node served them:
    /// the second of the device's own records.
    pub(crate) activation_list_bytes: &'a [u8],
    /// The sender device key hash of the device that sent the provisioning
    /// (ADR 0025 section 2.8.2): the only device whose overflow batches count.
    pub(crate) initiator: [u8; DEVICE_ADDRESS_HASH_LEN],
    /// Every grant the account held when the provisioning was sent
    /// (`total_grant_count`); more than `grants` means an overflow follows.
    pub(crate) total_grants: u32,
}

impl<'a> LinkedFacts<'a> {
    pub(super) fn of(linked: &'a Linked) -> Self {
        let device_id = linked.device_id().to_crypto();
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (ADR 0001 section 2.5 exit A1): the one read of the accepted seed for the linked facts of the publish"
        )]
        let seed = linked.provisioning().seed();
        Self {
            seed,
            device_id,
            offered_key: linked.draft().device_key().to_crypto(),
            listed_key: linked
                .device_list_crypto()
                .active_device(device_id)
                .map(|device| *device.key()),
            grants: linked.provisioning().grants(),
            correspondents: linked.provisioning().correspondents(),
            networks: linked.provisioning().identity_doc_crypto().network_ids(),
            listed_version: linked.device_list_crypto().version(),
            provisioning_list: linked.provisioning().device_list_crypto(),
            activation_list: linked.device_list_crypto(),
            identity_doc_bytes: linked.provisioning().identity_doc_bytes(),
            activation_list_bytes: linked.device_list_bytes(),
            initiator: linked
                .provisioning()
                .initiator_crypto()
                .key()
                .device_address_hash(),
            total_grants: linked.provisioning().total_grants(),
        }
    }

    /// The records the activation writes next to the grants.
    pub(super) fn records(&self) -> ActivationRecords {
        ActivationRecords::of(
            self.listed_version,
            self.initiator,
            self.total_grants,
            self.grants.len(),
        )
    }
}
