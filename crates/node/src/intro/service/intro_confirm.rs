// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmIntro`: a device deletes the blobs of its own intro queue that it has processed, so
//! their writers' shares come back (ADR 0021 section 2.7, "Confirm"). Each failing step answers
//! `DENIED` and deletes nothing:
//!
//! 1. the nonce (an "intro read" challenge for the derived queue key, same peer, spent whatever
//!    follows, ADR 0021 section 2.4);
//! 2. the owner under the state lock: the custodian key of the node's join for that device and
//!    nothing else (a temporary linking queue has its own confirm);
//! 3. the proof, verified with the lock released against the owner or the stand-in key, so a
//!    queue without an owner costs the same as a bad proof;
//! 4. the owner again, then the oldest unexpired window of the queue, and its names hashed;
//! 5. the owner a third time, then the delete and the release of the writers' shares.
//!
//! A confirm that names nothing the window holds writes nothing and answers the same empty
//! `ConfirmIntro` (section 2.12). The window argument is in `linking_confirm`.

use libp2p::PeerId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::mailbox_v1::{
    ChallengePurpose, ConfirmIntro,
    limits::{ACCOUNT_ID_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

use super::{ConfirmOutcome, IntroService};
use crate::{
    intro::{
        blob_name::intro_blob_name,
        store::{IntroBlobId, IntroStoreError},
    },
    store::lock,
};

impl IntroService {
    /// `ConfirmIntro` from `requester`, the peer the transport authenticated:
    /// deletes the named blobs of the intro queue of `request.device_id` of
    /// `request.account_id` (steps in the module documentation).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the store fails.
    pub fn confirm_intro(
        &self,
        request: &ConfirmIntro,
        requester: &PeerId,
    ) -> Result<ConfirmOutcome, IntroStoreError> {
        let queue = self
            .queue_keys
            .queue_key(&request.account_id, request.device_id);
        // Step 1: spent first, whatever follows.
        if !self.challenges.redeem(
            &request.challenge_nonce,
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            requester,
        ) {
            return Ok(ConfirmOutcome::Denied);
        }
        // Step 2. The lock is not held from here to the next `lock`.
        let owner = {
            let _state = lock(&self.state);
            self.custodian(&request.account_id, request.device_id)
        };
        // Step 3.
        let proof_is_valid = self.intro_confirm_verifier.verifies(
            owner.as_ref().unwrap_or(&self.stand_in_key),
            &queue,
            &request.challenge_nonce,
            &request.names,
            &request.auth_proof,
        );
        // Observable on every path, so a release build cannot sink the
        // stand-in verify when there is no owner.
        let proof_is_valid = std::hint::black_box(proof_is_valid);
        let Some(owner) = owner.filter(|_| proof_is_valid) else {
            return Ok(ConfirmOutcome::Denied);
        };
        // Step 4. No expiry here: the window read leaves expired blobs out, and
        // a confirm that names nothing held must not write.
        let now = self.now();
        let window = {
            let state = lock(&self.state);
            if self.custodian(&request.account_id, request.device_id) != Some(owner) {
                return Ok(ConfirmOutcome::Denied);
            }
            state.store.read(
                &queue,
                self.oldest_unexpired(now),
                MAX_GET_BLOBS,
                MAX_GET_RESPONSE_BLOB_BYTES,
            )?
        };
        // Step 5, with the lock released.
        let named: Vec<IntroBlobId> = window
            .iter()
            .filter(|blob| {
                request
                    .names
                    .as_slice()
                    .binary_search(&intro_blob_name(&blob.bytes))
                    .is_ok()
            })
            .map(|blob| blob.id)
            .collect();
        drop(window);
        if named.is_empty() {
            return Ok(ConfirmOutcome::Confirmed);
        }
        // Step 6. The ids still name the same blobs: the store never issues an
        // id twice (`AUTOINCREMENT`, pinned by `intro/store_tests.rs`).
        let mut state = lock(&self.state);
        if self.custodian(&request.account_id, request.device_id) != Some(owner) {
            return Ok(ConfirmOutcome::Denied);
        }
        let removed = state.store.delete_blobs(&queue, &named)?;
        Self::release(&mut state, &removed);
        Ok(ConfirmOutcome::Confirmed)
    }

    /// The custodian key of the node's join for `device_id` of `account_id`,
    /// or `None` (not the custodian, unknown, no prekeys held, revoked, or a
    /// failed lookup, which is logged without the account). One lookup on
    /// every path, so every case costs the same.
    fn custodian(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Option<DeviceAuthPublicKey> {
        self.devices
            .custodian_key(account_id, device_id)
            .unwrap_or_else(|_| {
                tracing::warn!("the intro custodian lookup failed; answering DENIED");
                None
            })
    }
}
