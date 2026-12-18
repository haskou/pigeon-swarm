// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of the new device after its reply (ADR 0025 section 2.8.5, value LV12), as the SDK's
//! public types.
//!
//! The wait itself is `pigeon_new_device::Machine::wait_step`: every
//! [`LISTING_FETCH_INTERVAL`](super::LISTING_FETCH_INTERVAL) the device fetches the account's
//! `DeviceList` from every node of the rotation and decides on all the answers together. It ends
//! when the newest verified list lists the device's key as active ([`WaitEnd::Linked`]: the caller
//! activates the device and writes to disk for the first time); when the verified lists revoke the
//! key (wipe); when the user cancels through [`CancelHandle`](super::CancelHandle) (wipe); or when
//! [`NEW_DEVICE_WAIT`](super::NEW_DEVICE_WAIT) passed since the acceptance on the monotonic clock
//! (wipe). The cap is checked before the fetch and again after the answer, so a slow node or a list
//! that lists the device a moment too late changes nothing: it is hard.
//!
//! This module holds the types that name the SDK's own `AcceptedProvisioning` and `DeviceDraft` and
//! the two methods that read the directory through [`SdkDirectory`](super::ports::SdkDirectory).

use pigeon_crypto::{
    device::DeviceId as CryptoDeviceId, identity_records::device_list::VerifiedDeviceList,
};

use super::{
    DeviceDraft, NewDeviceLinking, WipeReason,
    ports::{SdkDirectory, outcome, sdk_error},
};
use crate::identifiers::VerifiedDeviceList as SdkVerifiedDeviceList;
use crate::{
    identifiers::DeviceId,
    linking::{LinkingError, new_device_side::receive::AcceptedProvisioning},
    port::{DirectoryConnector, LinkingConnector},
};

/// The linked device: what the caller activates the profile from. It holds the
/// seed and the grants, so it has no `Clone`, `Debug` or `Display`.
pub struct Linked {
    device_id: DeviceId,
    device_list: VerifiedDeviceList,
    /// The signed bytes of `device_list`, exactly as the node served them.
    device_list_bytes: Vec<u8>,
    provisioning: AcceptedProvisioning,
    draft: Box<dyn DeviceDraft>,
}

impl Linked {
    /// The linked device the machine reported, with its draft as the SDK's own
    /// trait object.
    pub(super) fn new(
        device_id: CryptoDeviceId,
        device_list: VerifiedDeviceList,
        device_list_bytes: Vec<u8>,
        provisioning: AcceptedProvisioning,
        draft: Box<dyn DeviceDraft>,
    ) -> Self {
        Self {
            device_id: DeviceId::from_crypto(device_id),
            device_list,
            device_list_bytes,
            provisioning,
            draft,
        }
    }

    /// The device id the verified listing gives this device.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The verified `DeviceList` that lists the device.
    #[must_use]
    pub(crate) const fn device_list_crypto(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The verified `DeviceList` that lists the device.
    #[must_use]
    pub fn device_list(&self) -> SdkVerifiedDeviceList {
        SdkVerifiedDeviceList::from_crypto(self.device_list.clone())
    }

    /// The signed bytes of the `DeviceList` that lists the device, exactly as
    /// the node served them and as they verified: the activation keeps them as
    /// the device's own `DeviceList` (spec section 3.8.10), so the device never
    /// signs that version again.
    #[must_use]
    pub fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }

    /// The provisioning: the seed, the records and the grants to store.
    #[must_use]
    pub const fn provisioning(&self) -> &AcceptedProvisioning {
        &self.provisioning
    }

    /// The draft that holds the profile, the root key, the device key and the
    /// mailbox keys.
    #[must_use]
    pub fn draft(&self) -> &dyn DeviceDraft {
        self.draft.as_ref()
    }

    /// Hands over the parts for activation. The signed bytes of the list stay
    /// with [`Linked::device_list_bytes`] and are dropped here: take them first
    /// when they are needed.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        DeviceId,
        SdkVerifiedDeviceList,
        AcceptedProvisioning,
        Box<dyn DeviceDraft>,
    ) {
        (
            self.device_id,
            SdkVerifiedDeviceList::from_crypto(self.device_list),
            self.provisioning,
            self.draft,
        )
    }
}

/// How the wait ended.
#[expect(
    clippy::exhaustive_enums,
    reason = "the wait ends linked or wiped: the two ends of the linking state machine, which a caller must each handle"
)]
pub enum WaitEnd {
    /// The verified listing lists this device as active.
    Linked(Box<Linked>),
    /// Everything was wiped, for this reason.
    Wiped(WipeReason),
}

/// What one fetch of the wait did.
#[expect(
    clippy::exhaustive_enums,
    reason = "a caller handles both steps of the wait: fetch again, or the wait is over"
)]
pub enum WaitStep {
    /// Nothing decided; fetch again after the interval.
    Waiting,
    /// The wait is over.
    Ended(WaitEnd),
}

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// One fetch of the wait: every node of the rotation once, the answers judged together.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when the reply was not sent.
    /// A node that fails or serves a bad list is "no news", not an error.
    pub async fn wait_step<D: DirectoryConnector>(
        &mut self,
        directory: &D,
    ) -> Result<WaitStep, LinkingError> {
        self.machine
            .wait_step(&SdkDirectory::new(directory, self.timer.as_ref()))
            .await
            .map(outcome::wait_step)
            .map_err(sdk_error)
    }

    /// Fetches the `DeviceList` every [`LISTING_FETCH_INTERVAL`](super::LISTING_FETCH_INTERVAL)
    /// until the wait ends: [`WaitEnd::Linked`] when the verified listing lists
    /// the device, [`WaitEnd::Wiped`] for the deadline, a revocation or a
    /// cancel.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when the reply was not sent.
    pub async fn wait<D: DirectoryConnector>(
        &mut self,
        directory: &D,
    ) -> Result<WaitEnd, LinkingError> {
        self.machine
            .wait(&SdkDirectory::new(directory, self.timer.as_ref()))
            .await
            .map(outcome::wait_end)
            .map_err(sdk_error)
    }
}
