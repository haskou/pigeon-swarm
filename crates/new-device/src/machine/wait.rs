// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of the new device after its reply (ADR 0025 section 2.8.5, value
//! LV12).
//!
//! Every [`LISTING_FETCH_INTERVAL`] the device fetches the account's
//! `DeviceList` from every node of the rotation and decides on all the answers
//! together, never on the first one (ADR 0025 section 9.10). The wait ends when:
//!
//! - the newest verified list lists the device's key as active: [`WaitEnd::Linked`],
//!   the caller activates the device and writes to disk for the first time;
//! - the verified lists revoke the key: wipe;
//! - the user cancels, through [`CancelHandle`](crate::cancel::CancelHandle): wipe;
//! - [`NEW_DEVICE_WAIT`] passed since the acceptance on the monotonic clock:
//!   wipe. This is checked before the fetch and again after the answer, so a
//!   slow node or a list that lists the device a moment too late changes
//!   nothing: the cap is hard.

use std::time::Duration;

use pigeon_core::held_record::{HeldDeviceList, Verdict, judge};
use pigeon_crypto::{
    clock::timeout, device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::VerifiedDeviceList,
};

use super::{Held, Machine, Stage, WipeReason, listing::fetch_rotation};
use crate::{
    draft::{NewDeviceDraft, erase_then_end_session},
    error::LinkingError,
    invitation::InvitationPort,
    provisioning::{AcceptRounds, ProvisioningPort},
    reply::DeviceListSource,
    rotation::NodeRotation,
    timers::{LISTING_FETCH_INTERVAL, NEW_DEVICE_WAIT},
};

/// Why the wait ends before any verdict: the user cancelled, or `elapsed` since
/// the acceptance reached the cap. A cancel is named before the cap.
fn wait_cut_off(cancelled: bool, elapsed: Duration) -> Option<WipeReason> {
    if cancelled {
        Some(WipeReason::Cancelled)
    } else if elapsed >= NEW_DEVICE_WAIT {
        Some(WipeReason::Deadline)
    } else {
        None
    }
}

/// The linked device: what the caller activates the profile from. It holds the
/// seed and the grants through `P` and `D`, so it has no `Clone`, `Debug` or
/// `Display`.
pub struct Linked<P, D> {
    /// The device id the verified listing gives this device.
    pub device_id: DeviceId,
    /// The verified `DeviceList` that lists the device.
    pub device_list: VerifiedDeviceList,
    /// The signed bytes of `device_list`, exactly as the node served them.
    pub device_list_bytes: Vec<u8>,
    /// The provisioning: the seed, the records and the grants to store.
    pub provisioning: P,
    /// The draft that holds the profile, the root key, the device key and the
    /// mailbox keys.
    pub draft: D,
}

/// How the wait ended.
pub enum WaitEnd<P, D> {
    /// The verified listing lists this device as active.
    Linked(Box<Linked<P, D>>),
    /// Everything was wiped, for this reason.
    Wiped(WipeReason),
}

/// What one fetch of the wait did.
pub enum WaitStep<P, D> {
    /// Nothing decided; fetch again after the interval.
    Waiting,
    /// The wait is over.
    Ended(WaitEnd<P, D>),
}

/// The state of the device after the reply.
pub struct Waiting<P, D> {
    /// When the provisioning was accepted, on the monotonic clock.
    pub accepted_at: Duration,
    /// The accepted provisioning, its temporary session ended.
    pub provisioning: P,
    /// The draft the reply registered the mailboxes of.
    pub draft: D,
    /// The permanent device key the listing is expected to name.
    pub device_key: DeviceAuthPublicKey,
    /// The newest verified list: the one the provisioning carried, or a newer
    /// one the wait learned.
    pub known: VerifiedDeviceList,
    /// The signed bytes of `known`.
    pub known_bytes: Vec<u8>,
    /// The version no list may link the device at or below: the higher of the
    /// version the provisioning carried and the one rule R3 verified before the
    /// reply (ADR 0025 section 9.10). It never falls.
    pub floor: u64,
    /// The nodes every fetch asks.
    pub rotation: NodeRotation,
}

impl<P, D: NewDeviceDraft> Waiting<P, D> {
    /// The wait that follows a sent reply. `known` is the newest verified list
    /// (the one the provisioning carried) and `known_bytes` its signed bytes.
    pub fn new(
        held: Held<P, D>,
        draft: D,
        known: VerifiedDeviceList,
        known_bytes: Vec<u8>,
        rotation: NodeRotation,
    ) -> Self {
        Self {
            accepted_at: held.accepted_at,
            device_key: *draft.device_key(),
            provisioning: held.provisioning,
            draft,
            floor: known.version().max(held.floor),
            known,
            known_bytes,
            rotation,
        }
    }
}

impl<I, A, X, P, D> Machine<I, A, X, P, D>
where
    I: InvitationPort,
    A: AcceptRounds<P>,
    D: NewDeviceDraft,
    P: Send + Sync,
{
    /// One fetch of the wait: every node of the rotation is asked once and the
    /// answers are judged together.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when the reply was not sent.
    /// A node that fails or serves a bad list is "no news", not an error.
    pub async fn wait_step<L, Dr>(&mut self, source: &L) -> Result<WaitStep<P, D>, LinkingError>
    where
        L: DeviceListSource<P>,
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        let stage = std::mem::replace(&mut self.stage, Stage::Over);
        let Stage::Waiting(mut waiting) = stage else {
            self.stage = stage;
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        let context = self.reply_context();
        let accepted_at = waiting.accepted_at;
        let cut_off = || {
            wait_cut_off(
                context.cancel.is_cancelled(),
                context.elapsed_since(accepted_at),
            )
        };
        if let Some(reason) = cut_off() {
            return Ok(self.ended::<Dr>(waiting, reason));
        }
        // The fetch may not run past the cap either, and a cancel or the cap
        // ends the rotation before the next node is asked.
        let fetched = timeout(
            self.timer.as_ref(),
            NEW_DEVICE_WAIT.saturating_sub(context.elapsed_since(accepted_at)),
            fetch_rotation(
                source,
                &waiting.rotation,
                &waiting.provisioning,
                LISTING_FETCH_INTERVAL,
                &|| cut_off().is_some(),
            ),
        )
        .await
        .unwrap_or(None);
        if let Some(reason) = cut_off() {
            return Ok(self.ended::<Dr>(waiting, reason));
        }
        let Some(answers) = fetched else {
            self.stage = Stage::Waiting(waiting);
            return Ok(WaitStep::Waiting);
        };
        let verdict = judge(
            &answers,
            self.port.identity_doc(&waiting.provisioning).keys(),
            HeldDeviceList::new(&waiting.known, &waiting.known_bytes),
            waiting.known.version().max(waiting.floor),
            &waiting.device_key,
        );
        match verdict {
            Verdict::NoNews => {}
            Verdict::Newer { list, bytes } => {
                waiting.known = *list;
                waiting.known_bytes = bytes;
            }
            Verdict::Revoked => return Ok(self.ended::<Dr>(waiting, WipeReason::Revoked)),
            Verdict::Linked {
                device_id,
                list,
                bytes,
            } => {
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
    pub async fn wait<L, Dr>(&mut self, source: &L) -> Result<WaitEnd<P, D>, LinkingError>
    where
        L: DeviceListSource<P>,
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        loop {
            match self.wait_step::<L, Dr>(source).await? {
                WaitStep::Ended(end) => return Ok(end),
                WaitStep::Waiting => {
                    self.cancel
                        .sleep(self.timer.as_ref(), LISTING_FETCH_INTERVAL)
                        .await;
                }
            }
        }
    }

    /// Wipes `waiting` (the stage is already over) and reports why.
    fn ended<Dr>(&self, mut waiting: Box<Waiting<P, D>>, reason: WipeReason) -> WaitStep<P, D>
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        tracing::info!(?reason, "the new device wipes the linking");
        let held: &mut Waiting<P, D> = &mut waiting;
        erase_then_end_session(Some(&mut held.draft), || {
            self.port.end_session(&mut held.provisioning);
        });
        WaitStep::Ended(WaitEnd::Wiped(reason))
    }
}

#[cfg(test)]
mod tests;
