// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of the new device after its reply (ADR 0025 section 2.8.5, value
//! LV12, decided by the user on 2026-10-28).
//!
//! Every [`LISTING_FETCH_INTERVAL`] the device fetches the account's
//! `DeviceList` from another node than the fetch before. The wait ends when:
//!
//! - a verified newer list lists the device's key as active: [`WaitEnd::Linked`],
//!   the caller activates the device and writes to disk for the first time;
//! - a verified newer list lists the key as revoked: wipe;
//! - the user cancels, through [`CancelHandle`]: wipe;
//! - [`NEW_DEVICE_WAIT`] passed since the acceptance on the monotonic clock:
//!   wipe. This is checked before the fetch and again after the answer, so a
//!   slow node or a list that lists the device a moment too late changes
//!   nothing: the cap is hard.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::VerifiedDeviceList,
};
use pigeon_new_device::ProvisioningPort as _;
use tokio::sync::Notify;

use super::{
    DeviceDraft, Held, LISTING_FETCH_INTERVAL, NEW_DEVICE_WAIT, NewDeviceLinking, Stage,
    WipeReason,
    listing::{Verdict, fetch_from_rotation, judge},
    ports::PORT,
    rotation::NodeRotation,
};
use crate::{
    linking::{LinkingError, receive::AcceptedProvisioning},
    peer::HeldDeviceList,
    port::{DirectoryConnector, LinkingConnector},
};

/// Cancels a linking from another task. Cloneable; cancelling twice is the same
/// as once.
#[derive(Clone, Default)]
pub struct CancelHandle {
    flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
}

impl CancelHandle {
    /// Asks the linking to wipe itself at its next step; wakes a wait that is
    /// sleeping between two fetches.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Sleeps `interval`, or less when cancelled meanwhile. The wait between
    /// two sends of a `Register` (`reply_step::register_retry`) sleeps here too,
    /// so a cancel ends it.
    pub(super) async fn sleep(&self, interval: Duration) {
        let _ = tokio::time::timeout(interval, self.wake.notified()).await;
    }
}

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
    /// The device id the verified listing gives this device.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The verified `DeviceList` that lists the device.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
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
        VerifiedDeviceList,
        AcceptedProvisioning,
        Box<dyn DeviceDraft>,
    ) {
        (
            self.device_id,
            self.device_list,
            self.provisioning,
            self.draft,
        )
    }
}

/// How the wait ended.
pub enum WaitEnd {
    /// The verified listing lists this device as active.
    Linked(Box<Linked>),
    /// Everything was wiped, for this reason.
    Wiped(WipeReason),
}

/// What one fetch of the wait did.
pub enum WaitStep {
    /// Nothing decided; fetch again after the interval.
    Waiting,
    /// The wait is over.
    Ended(WaitEnd),
}

/// The state of the device after the reply.
pub(super) struct Waiting {
    accepted_at: Duration,
    provisioning: AcceptedProvisioning,
    draft: Box<dyn DeviceDraft>,
    device_key: DeviceAuthPublicKey,
    known: VerifiedDeviceList,
    known_bytes: Vec<u8>,
    rotation: NodeRotation,
}

impl Waiting {
    /// The wait that follows a sent reply. `known` is the newest verified list
    /// (the one R3 fetched) and `known_bytes` its signed bytes.
    pub(super) fn new(
        held: Held,
        draft: Box<dyn DeviceDraft>,
        known: VerifiedDeviceList,
        known_bytes: Vec<u8>,
        rotation: NodeRotation,
    ) -> Self {
        let mut provisioning = held.provisioning;
        PORT.end_session(&mut provisioning);
        Self {
            accepted_at: held.accepted_at,
            device_key: *draft.device_key(),
            provisioning,
            draft,
            known,
            known_bytes,
            rotation,
        }
    }

    pub(super) const fn accepted_at(&self) -> Duration {
        self.accepted_at
    }

    pub(super) fn carried_grant_count(&self) -> usize {
        PORT.carried_grant_count(&self.provisioning)
    }

    /// Erases what the device made; the rest drops with the value.
    pub(super) fn erase(&mut self) {
        self.draft.erase();
        PORT.end_session(&mut self.provisioning);
    }
}

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// One fetch of the wait, from the next node of the rotation.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when the reply was not sent.
    /// A node that fails or serves a bad list is "no news", not an error.
    pub async fn wait_step<D: DirectoryConnector>(
        &mut self,
        directory: &D,
    ) -> Result<WaitStep, LinkingError> {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Waiting(mut waiting) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        if self.cancel.is_cancelled() {
            return Ok(Self::ended(waiting, WipeReason::Cancelled));
        }
        let elapsed = self.elapsed_since(waiting.accepted_at);
        if elapsed >= NEW_DEVICE_WAIT {
            return Ok(Self::ended(waiting, WipeReason::Deadline));
        }
        // The fetch may not run past the cap either.
        let fetched = tokio::time::timeout(
            NEW_DEVICE_WAIT.saturating_sub(elapsed),
            fetch_from_rotation(
                directory,
                &mut waiting.rotation,
                &waiting.provisioning,
                LISTING_FETCH_INTERVAL,
            ),
        )
        .await
        .unwrap_or(None);
        if self.cancel.is_cancelled() {
            return Ok(Self::ended(waiting, WipeReason::Cancelled));
        }
        if self.elapsed_since(waiting.accepted_at) >= NEW_DEVICE_WAIT {
            return Ok(Self::ended(waiting, WipeReason::Deadline));
        }
        let Some(bytes) = fetched else {
            self.stage = Stage::Waiting(waiting);
            return Ok(WaitStep::Waiting);
        };
        let verdict = judge(
            &bytes,
            waiting.provisioning.identity_doc().keys(),
            HeldDeviceList::new(&waiting.known, &waiting.known_bytes),
            waiting.known.version(),
            &waiting.device_key,
        );
        match verdict {
            Verdict::NoNews => {}
            Verdict::Newer(list) => {
                waiting.known = *list;
                waiting.known_bytes = bytes;
            }
            Verdict::Revoked => return Ok(Self::ended(waiting, WipeReason::Revoked)),
            Verdict::Linked { device_id, list } => {
                let Waiting {
                    provisioning,
                    draft,
                    ..
                } = *waiting;
                return Ok(WaitStep::Ended(WaitEnd::Linked(Box::new(Linked {
                    device_id,
                    device_list: *list,
                    device_list_bytes: bytes,
                    provisioning,
                    draft,
                }))));
            }
        }
        self.stage = Stage::Waiting(waiting);
        Ok(WaitStep::Waiting)
    }

    /// Fetches the `DeviceList` every [`LISTING_FETCH_INTERVAL`] until the wait
    /// ends: [`WaitEnd::Linked`] when the verified listing lists the device,
    /// [`WaitEnd::Wiped`] for the deadline, a revocation or a cancel.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when the reply was not sent.
    pub async fn wait<D: DirectoryConnector>(
        &mut self,
        directory: &D,
    ) -> Result<WaitEnd, LinkingError> {
        loop {
            match self.wait_step(directory).await? {
                WaitStep::Ended(end) => return Ok(end),
                WaitStep::Waiting => self.cancel.sleep(LISTING_FETCH_INTERVAL).await,
            }
        }
    }

    /// Wipes `waiting` (the stage is already over) and reports why.
    fn ended(mut waiting: Box<Waiting>, reason: WipeReason) -> WaitStep {
        tracing::info!(?reason, "the new device wipes the linking");
        waiting.erase();
        WaitStep::Ended(WaitEnd::Wiped(reason))
    }
}
