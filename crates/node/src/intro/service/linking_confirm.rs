// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmLinkingIntro`: the new device deletes blobs of its temporary intro
//! queue that it has processed, so a `ReadIntro` capped at `MAX_GET_BLOBS`
//! blobs or 1 MiB can page past them (ADR 0025 section 2.8.3, "The confirm").
//!
//! In order, each step answering `DENIED` and deleting nothing when it fails:
//!
//! 1. the nonce: an "intro read" challenge for the intro queue key of
//!    (temporary account, 1), issued to the same authenticated peer,
//!    unexpired, and spent whatever the rest of the request answers (ADR 0021
//!    section 2.4: the intro confirm redeems the intro read purpose);
//! 2. the owner, under the state lock: the temporary device key the queue is
//!    bound to. Only a linking binding counts: a device's intro queue, or a
//!    queue closed, expired or never opened, has none;
//! 3. the proof, verified with the lock released, against the owner or, when
//!    there is none, against the stand-in key, and the result passed through
//!    `black_box`, so a queue with no binding costs the same signature check
//!    as a bound queue with a bad proof (SL-PS584 F3);
//! 4. the owner again under the lock (the queue may have been closed or
//!    expired while the proof was checked), then the oldest window of the
//!    queue, the one `ReadIntro` answers with;
//! 5. the names of that window, hashed with the lock released;
//! 6. the owner a third time under the lock, then the delete of the blobs of
//!    the window whose name the request lists, and the release of their
//!    writers' shares.
//!
//! The names were checked before any of this, when the request was decoded:
//! 1 to `MAX_GET_BLOBS` names of 32 bytes in strictly ascending order
//! (`IntroBlobNames`), so the signed bytes have one encoding.
//!
//! **Why the window is enough.** A device names only blobs a `ReadIntro`
//! returned, and a read returns the oldest blobs of the queue up to the two
//! caps. Later writes come after them in that order, and a delete only removes
//! blobs, so every named blob that is still stored is still inside the oldest
//! window: the confirm never reads or hashes more than a read returns. A name
//! that is not in the window (a blob already deleted or expired, or a name
//! never served) deletes nothing and is not an error, so the answer tells
//! nothing about how many blobs went.

use libp2p::PeerId;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
};
use pigeon_proto::mailbox_v1::{
    ChallengePurpose, ConfirmLinkingIntro, IntroQueueKey,
    limits::{MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

use super::{ConfirmOutcome, IntroService, State};
use crate::{
    intro::{
        blob_name::intro_blob_name,
        store::{IntroBlobId, IntroStoreError},
    },
    store::lock,
};

impl IntroService {
    /// `ConfirmLinkingIntro` from `requester`, the peer the transport
    /// authenticated: deletes the named blobs of the temporary queue of
    /// `request.account_id` (steps in the module documentation).
    ///
    /// # Errors
    /// [`IntroStoreError`] when the store fails.
    pub fn confirm_linking(
        &self,
        request: &ConfirmLinkingIntro,
        requester: &PeerId,
    ) -> Result<ConfirmOutcome, IntroStoreError> {
        let queue = self
            .queue_keys
            .queue_key(&request.account_id, LINKING_DEVICE_ID);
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
        let owner = Self::linking_owner(&lock(&self.state), &queue);
        // Step 3.
        let proof_is_valid = self.confirm_verifier.verifies(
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
        // Step 4.
        let now = self.now();
        let window = {
            let mut state = lock(&self.state);
            if Self::linking_owner(&state, &queue) != Some(owner) {
                return Ok(ConfirmOutcome::Denied);
            }
            self.expire_locked(&mut state, now)?;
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
        // Step 6. The ids were read before the lock was dropped; they still
        // name the same blobs because the store never issues an id twice
        // (`AUTOINCREMENT`, pinned by `intro/store_tests.rs`), so a blob
        // written after the window read cannot be hit. This owner check is
        // therefore defence in depth (SL-PS827 item 2).
        let mut state = lock(&self.state);
        if Self::linking_owner(&state, &queue) != Some(owner) {
            return Ok(ConfirmOutcome::Denied);
        }
        let removed = state.store.delete_blobs(&queue, &named)?;
        Self::release(&mut state, &removed);
        Ok(ConfirmOutcome::Confirmed)
    }

    /// The temporary device key `queue` is bound to, or `None`. A device's
    /// intro queue has a custodian key but no linking binding, so it is `None`
    /// here: this confirm deletes only from a temporary queue. One map lookup
    /// on every path, so a bound and an unbound queue cost the same. A read
    /// of the binding, reviewed in the E3 list of
    /// `tests/integration/surface_guards/rules.rs`.
    fn linking_owner(state: &State, queue: &IntroQueueKey) -> Option<DeviceAuthPublicKey> {
        state.linking.get(queue).copied()
    }
}
