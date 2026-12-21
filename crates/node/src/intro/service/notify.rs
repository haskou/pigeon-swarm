// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queue as the notify streams see it (ADR 0036 rules 3, 7 and 8):
//! the check of an intro subscribe, and the wake-up and the close of the stream
//! of a queue. See [`super::data_path`] for the write that wakes it and
//! [`super::housekeeping`] for the purge that closes it.
//!
//! The owner of a queue for a subscribe is its custodian key and nothing else:
//! the temporary key of a linking queue signs only the three proofs of ADR 0025
//! section 2.1, so no temporary queue has a stream, and its subscribe is
//! verified against the stand-in key like an unknown account.

use std::{hint::black_box, sync::OnceLock};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, intro_notify_proof::IntroNotifySubscribe,
};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::limits::ACCOUNT_ID_BYTES};

use super::IntroService;
use crate::notify::{NoticeKey, NotifyHub};

/// The device the custodian lookup asks for when a subscribe names a device id
/// outside 1 to 127: the lookup costs the same join decode as for a device
/// that does not exist, and its answer is dropped.
const LOOKUP_DEVICE_FOR_AN_ID_OUT_OF_RANGE: u8 = 1;

impl IntroService {
    /// Gives the service the hub of the notify streams: from now on a stored
    /// `PutIntro` wakes the stream of its queue, and a purge closes it. Bound
    /// once; a second call changes nothing.
    pub fn bind_notices(&self, hub: NotifyHub) {
        let _ = self.notices.set(hub);
    }

    fn notices(&self) -> Option<&NotifyHub> {
        OnceLock::get(&self.notices)
    }

    /// Wakes the stream of the queue of (`account_id`, `device_id`), after a
    /// blob was stored in it.
    pub(super) fn wake_notice(&self, account_id: [u8; ACCOUNT_ID_BYTES], device_id: u8) {
        if let Some(hub) = self.notices() {
            hub.landed(&NoticeKey::Intro {
                account_id,
                device_id,
            });
        }
    }

    /// Closes the stream of the queue of (`account_id`, `device_id`): its
    /// authorisation ended.
    pub(super) fn close_notice(&self, account_id: [u8; ACCOUNT_ID_BYTES], device_id: u8) {
        if let Some(hub) = self.notices() {
            hub.close(&NoticeKey::Intro {
                account_id,
                device_id,
            });
        }
    }

    /// The device key that owns the queue for a notify stream: the active
    /// custodian key, `None` for every other case alike (an unknown account or
    /// device, a revoked key, a node that is not the custodian, a temporary
    /// linking queue, a device id outside 1 to 127).
    pub(crate) fn notify_owner(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Option<DeviceAuthPublicKey> {
        let in_range = DeviceId::new(device_id).is_ok();
        let asked = if in_range {
            device_id
        } else {
            LOOKUP_DEVICE_FOR_AN_ID_OUT_OF_RANGE
        };
        let owner = self
            .devices
            .custodian_key(account_id, asked)
            .unwrap_or_else(|_| {
                tracing::warn!("the intro custodian lookup failed; answering DENIED");
                None
            });
        owner.filter(|_| in_range)
    }

    /// Checks an intro subscribe: the key that owns its queue when the proof
    /// verifies under it, `None` otherwise. One custodian lookup and one
    /// signature check on every path, whatever the answer.
    pub(crate) fn verify_notify(
        &self,
        subscribe: &IntroNotifySubscribe,
        node_peer_id: &[u8],
        nonce: &ChallengeNonce,
    ) -> Option<DeviceAuthPublicKey> {
        let owner = self.notify_owner(subscribe.account_id(), subscribe.device_id());
        let proof_is_valid = subscribe
            .verify(
                owner.as_ref().unwrap_or(&self.stand_in_key),
                node_peer_id,
                nonce,
            )
            .is_ok();
        // `black_box` makes the verify result observable on every path, so a
        // release build cannot sink the stand-in verify when the key is absent.
        let proof_is_valid = black_box(proof_is_valid);
        owner.filter(|_| proof_is_valid)
    }
}

#[cfg(test)]
mod tests;
