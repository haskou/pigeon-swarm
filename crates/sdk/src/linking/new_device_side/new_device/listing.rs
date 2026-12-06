// SPDX-License-Identifier: AGPL-3.0-only
//! R3 on the SDK side: the token of the fresh `DeviceList` (ADR 0011 section
//! 2.6; ADR 0025 section 2.8.4, "The reply") and the one place that makes it.
//!
//! The fetch loop and the verdict on what a node served are in
//! `pigeon-new-device` (`fetch_verified`) and `pigeon_core::held_record`
//! (`judge`). A list that does not verify under the account's keys, an older
//! one, or one that is not newer than the held list is "no news" there; only a
//! list signed by the account that is newer than the held one can say the
//! device is active (the linking succeeded) or revoked (the existing side
//! revoked it).

use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_new_device::LinkingError as PortError;

use crate::identifiers::VerifiedDeviceList as SdkVerifiedDeviceList;
use crate::{
    linking::AcceptedProvisioning,
    peer::{HeldDeviceList, verify_device_list},
};

/// The `DeviceList` of the account as the new device fetched and verified it
/// just now: the proof that R3 ran (ADR 0011 section 2.6; ADR 0025 section
/// 2.8.4, "The reply").
///
/// The reply of kind "confirmed" hands over a device key and write grants, so
/// it may be sealed only after the sending device was seen as the active holder
/// in a list fetched for this reply. `AcceptedProvisioning::seal_confirmed_reply`
/// takes this token and nothing else for the list, so a list the provisioning
/// carried, a cached one, or any other [`VerifiedDeviceList`] cannot stand in:
/// the only way to make a token is the fresh fetch of this module, and the field and the
/// constructor are private to this module.
///
/// No `Clone`: one token per fetch.
pub struct FreshDeviceList(VerifiedDeviceList);

impl FreshDeviceList {
    /// The fetched and verified list.
    #[must_use]
    pub(crate) const fn list_crypto(&self) -> &VerifiedDeviceList {
        &self.0
    }

    /// The fetched and verified list.
    #[must_use]
    pub fn list(&self) -> SdkVerifiedDeviceList {
        SdkVerifiedDeviceList::from_crypto(self.0.clone())
    }

    /// The list, given up: the new device keeps it as the held list while it
    /// waits for its listing.
    pub(super) fn into_list(self) -> VerifiedDeviceList {
        self.0
    }
}

/// R3 for one served list: the [`FreshDeviceList`] token of `served`, when the
/// bytes verify under the keys of the account of `provisioning` and are not
/// older than the list the provisioning carried (a list at the same version
/// must be the same bytes). The one place that makes the token: the field is
/// private to this module and the port method that reaches this function is
/// the only caller.
///
/// # Errors
///
/// [`PortError::DeviceListUnavailable`] when `served` does not verify, is older
/// than the carried list, or is a different list at the same version; the
/// caller skips the node like one that does not answer.
pub(super) fn fresh_list(
    served: &[u8],
    provisioning: &AcceptedProvisioning,
) -> Result<FreshDeviceList, PortError> {
    let held = HeldDeviceList::new(
        provisioning.device_list_crypto(),
        provisioning.device_list_bytes(),
    );
    verify_device_list(
        served,
        provisioning.identity_doc_crypto().keys(),
        Some(held),
    )
    .map(FreshDeviceList)
    .map_err(|_| PortError::DeviceListUnavailable)
}
