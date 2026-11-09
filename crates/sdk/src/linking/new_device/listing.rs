// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the account's `DeviceList` from the directory nodes: the fetch (one
//! node, bounded in time) and the verdict on what it served (a pure function).
//!
//! The verdict never lets a node end the linking by itself. A list that does
//! not verify under the account's keys, an older one, or one that is not
//! newer than the held list is "no news": the wait goes on. Only a list signed
//! by the account that is newer than the held one can say the device is
//! active (the linking succeeded) or revoked (the existing side revoked it).

use std::time::Duration;

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, VerifiedDeviceList},
    },
};

use super::{LISTING_FETCH_INTERVAL, rotation::NodeRotation};
use crate::{
    directory::DirectoryClient,
    error::TransportError,
    linking::{LinkingError, receive::AcceptedProvisioning},
    peer::{HeldDeviceList, verify_device_list},
    port::DirectoryConnector,
};

/// The `DeviceList` of the account as the new device fetched and verified it
/// just now: the proof that R3 ran (ADR 0011 section 2.6; ADR 0025 section
/// 2.8.4, "The reply").
///
/// The reply of kind "confirmed" hands over a device key and write grants, so
/// it may be sealed only after the sending device was seen as the active holder
/// in a list fetched for this reply. [`AcceptedProvisioning::seal_confirmed_reply`]
/// takes this token and nothing else for the list, so a list the provisioning
/// carried, a cached one, or any other [`VerifiedDeviceList`] cannot stand in:
/// the only way to make a token is the fresh fetch of this module, and the field and the
/// constructor are private to this module (card PS-730, review SL-PS712).
///
/// No `Clone`: one token per fetch.
///
/// [`AcceptedProvisioning::seal_confirmed_reply`]: crate::linking::AcceptedProvisioning::seal_confirmed_reply
pub struct FreshDeviceList(VerifiedDeviceList);

impl FreshDeviceList {
    /// The fetched and verified list.
    #[must_use]
    pub const fn list(&self) -> &VerifiedDeviceList {
        &self.0
    }

    /// The list, given up: the new device keeps it as the held list while it
    /// waits for its listing.
    pub(super) fn into_list(self) -> VerifiedDeviceList {
        self.0
    }
}

/// What a served `DeviceList` means for the waiting device.
pub(super) enum Verdict {
    /// Nothing usable or nothing new: keep waiting.
    NoNews,
    /// A verified newer list that settles nothing for this device (it lists
    /// the key as standby, or not at all): it becomes the held list.
    Newer(Box<VerifiedDeviceList>),
    /// A verified newer list that lists the device's key as the active holder
    /// of `device_id`.
    Linked {
        device_id: DeviceId,
        list: Box<VerifiedDeviceList>,
    },
    /// A verified newer list that lists the key as revoked.
    Revoked,
}

/// Judges `bytes`, the list a node served, against the held list.
pub(super) fn judge(
    bytes: &[u8],
    keys: &AccountKeys,
    held: HeldDeviceList<'_>,
    held_version: u64,
    device_key: &DeviceAuthPublicKey,
) -> Verdict {
    let Ok(list) = verify_device_list(bytes, keys, Some(held)) else {
        return Verdict::NoNews;
    };
    if list.version() <= held_version {
        return Verdict::NoNews;
    }
    match list.devices().status(device_key) {
        Some(DeviceStatus::Active(device_id)) => Verdict::Linked {
            device_id,
            list: Box::new(list),
        },
        Some(DeviceStatus::Revoked(_)) => Verdict::Revoked,
        Some(DeviceStatus::Standby(_)) | None => Verdict::Newer(Box::new(list)),
    }
}

/// The bytes of the `DeviceList` of the account of `provisioning` at the node
/// at `address`, in at most `limit`. The new device has no profile anchor
/// before its activation, so the list leaves the served list by the exit of
/// the new device (X3 of holder SL-HOLD-PS1114), never as an observed own list.
///
/// # Errors
/// [`LinkingError::Transport`] when the node does not answer in time or
/// refuses; [`LinkingError::DeviceListUnavailable`] for a list served for
/// another account than the provisioning's.
pub(super) async fn fetch_list<D: DirectoryConnector>(
    directory: &D,
    address: &str,
    provisioning: &AcceptedProvisioning,
    limit: Duration,
) -> Result<Vec<u8>, LinkingError> {
    let account_id = *provisioning.account_id().as_bytes();
    let attempt = async {
        let node = directory.connect_directory(address).await?;
        DirectoryClient::new(node)
            .fetch_device_list(account_id)
            .await
    };
    let served = tokio::time::timeout(limit, attempt)
        .await
        .unwrap_or(Err(TransportError::TimedOut))?;
    served
        .for_new_device(provisioning)
        .map_err(|_| LinkingError::DeviceListUnavailable)
}

/// Fetches the list from the first node of the rotation that answers, and
/// moves the rotation past it. `None` when no node answered.
pub(super) async fn fetch_from_rotation<D: DirectoryConnector>(
    directory: &D,
    rotation: &mut NodeRotation,
    provisioning: &AcceptedProvisioning,
    limit: Duration,
) -> Option<Vec<u8>> {
    for index in rotation.cycle() {
        let address = rotation.address(index)?.to_owned();
        match fetch_list(directory, &address, provisioning, limit).await {
            Ok(bytes) => {
                rotation.answered_by(index);
                return Some(bytes);
            }
            Err(error) => {
                tracing::debug!(%error, "a directory node did not serve the device list");
            }
        }
    }
    None
}

/// R3: the newest `DeviceList` of the account that verifies under its keys and
/// is not older than `held`, from the first node of the rotation that serves
/// one, as the [`FreshDeviceList`] token that the reply of kind "confirmed"
/// needs. A node that serves a list that does not verify is skipped like one
/// that does not answer.
///
/// # Errors
///
/// [`LinkingError::DeviceListUnavailable`] when no node served a usable list.
pub(super) async fn fetch_verified<D: DirectoryConnector>(
    directory: &D,
    rotation: &mut NodeRotation,
    provisioning: &AcceptedProvisioning,
    held: HeldDeviceList<'_>,
) -> Result<(FreshDeviceList, Vec<u8>), LinkingError> {
    let keys = provisioning.identity_doc().keys();
    for index in rotation.cycle() {
        let Some(address) = rotation.address(index).map(str::to_owned) else {
            break;
        };
        let Ok(bytes) = fetch_list(directory, &address, provisioning, LISTING_FETCH_INTERVAL).await
        else {
            continue;
        };
        if let Ok(list) = verify_device_list(&bytes, keys, Some(held)) {
            rotation.answered_by(index);
            return Ok((FreshDeviceList(list), bytes));
        }
    }
    Err(LinkingError::DeviceListUnavailable)
}
