// SPDX-License-Identifier: AGPL-3.0-only
//! `PutIntro`, `ReadIntro` and the confirm: the data path of an intro queue,
//! once a ticket or a challenge has been spent. See [`super::reserve`] for the
//! ticket and [`super::housekeeping`] for the expiry, the purge and the
//! linking queue lifecycle.

use libp2p::PeerId;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, IntroQueueKey, PutIntro, ReadIntro,
        limits::{ACCOUNT_ID_BYTES, MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
    },
};

use super::{IntroBlob, IntroService, PutOutcome, QueueKind, ReadOutcome, Requester};
use crate::{
    intro::{
        blob_name::intro_blob_name,
        limits::MIN_INTRO_BLOB_BYTES,
        store::{IntroBlobId, IntroStoreError},
    },
    store::lock,
};

impl IntroService {
    /// The challenge of the purpose "intro read" for `queue` (the `Challenge`
    /// request of ADR 0021 section 2.4), issued to `requester`, the peer the
    /// transport authenticated. Like the mailbox read challenge it is issued
    /// for **any** queue key, without asking whether this node holds the
    /// queue, so issuing tells nothing about which devices it is the custodian
    /// of. `None` when the challenge book has no room or no randomness.
    pub fn issue_read_challenge(
        &self,
        queue: &IntroQueueKey,
        requester: &PeerId,
    ) -> Option<ChallengeNonce> {
        self.challenges
            .issue(ChallengePurpose::IntroRead, queue.as_bytes(), requester)
    }

    /// `PutIntro`: spends the ticket and stores the blob if it fits.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the store fails.
    pub fn put(
        &self,
        request: &PutIntro,
        requester: &Requester,
    ) -> Result<PutOutcome, IntroStoreError> {
        let size = request.blob.len();
        if !(MIN_INTRO_BLOB_BYTES..=MAX_BLOB_BYTES).contains(&size) {
            return Ok(PutOutcome::Denied);
        }
        let queue = self
            .queue_keys
            .queue_key(&request.account_id, request.device_id);
        let ticket = ChallengeNonce::new(*request.ticket.as_bytes());
        if !self.challenges.redeem(
            &ticket,
            ChallengePurpose::IntroTicket,
            queue.as_bytes(),
            &requester.peer,
        ) {
            return Ok(PutOutcome::Denied);
        }
        let now = self.now();
        let mut state = lock(&self.state);
        if self
            .queue_owner(&state, &queue, &request.account_id, request.device_id)
            .is_none()
        {
            return Ok(PutOutcome::Denied);
        }
        self.expire_locked(&mut state, now)?;
        let kind = if state.linking.contains_key(&queue) {
            QueueKind::Linking
        } else {
            QueueKind::Stranger
        };
        let size = size as u64;
        if state
            .ledger
            .admit(&queue, kind, requester.prefix, size)
            .is_err()
        {
            return Ok(PutOutcome::QuotaExceeded);
        }
        let id = state
            .store
            .insert(&queue, kind, Self::unix_seconds(now), &request.blob)?;
        state
            .ledger
            .record(id, &queue, kind, requester.prefix, size);
        Ok(PutOutcome::Stored)
    }

    /// `ReadIntro`: the unexpired blobs of the queue, each with its name (ADR
    /// 0025 section 2.8.3), after the challenge of the purpose "intro read"
    /// and the device key's proof. Deletes nothing and releases no share. The
    /// names are hashed after the state lock is released.
    ///
    /// **The signature check runs outside the state lock** (SL-PS584 F1): the
    /// owner key is taken under the lock, the lock is dropped, the proof is
    /// verified, and the lock is taken again for the read. A slow or hostile
    /// verifier therefore cannot stall `ReserveIntro`, `PutIntro` or the
    /// housekeeping. The owner is looked up **again** after the second lock and
    /// must still be the key that was verified: a queue closed, revoked or
    /// re-bound while the proof was being checked answers `Denied`, never the
    /// blobs of a queue its owner no longer controls.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the store fails.
    pub fn read(
        &self,
        request: &ReadIntro,
        requester: &PeerId,
    ) -> Result<ReadOutcome, IntroStoreError> {
        let queue = self
            .queue_keys
            .queue_key(&request.account_id, request.device_id);
        // Spent first, whatever follows: the owner can try a challenge once.
        if !self.challenges.redeem(
            &request.challenge_nonce,
            ChallengePurpose::IntroRead,
            queue.as_bytes(),
            requester,
        ) {
            return Ok(ReadOutcome::Denied);
        }
        let owner = {
            let state = lock(&self.state);
            self.queue_owner(&state, &queue, &request.account_id, request.device_id)
        };
        // The lock is not held from here to the second `lock`.
        // A queue with no owner key is verified against the stand-in key, so it
        // costs the signature check of a bad proof and its `DENIED` cannot be
        // told from one (ADR 0021 sections 2.4 and 2.7).
        let proof_is_valid = self.verifier.verifies(
            owner.as_ref().unwrap_or(&self.stand_in_key),
            &request.account_id,
            request.device_id,
            &request.challenge_nonce,
            &request.auth_proof,
        );
        // `black_box` makes the verify result observable on every path, so a
        // release build cannot sink the stand-in verify when the key is absent.
        let proof_is_valid = std::hint::black_box(proof_is_valid);
        let Some(owner) = owner.filter(|_| proof_is_valid) else {
            return Ok(ReadOutcome::Denied);
        };
        let now = self.now();
        let mut state = lock(&self.state);
        // The binding or the custodian key may have changed while the proof was
        // checked outside the lock (no TOCTOU).
        let still_owner = self.queue_owner(&state, &queue, &request.account_id, request.device_id);
        if still_owner != Some(owner) {
            return Ok(ReadOutcome::Denied);
        }
        self.expire_locked(&mut state, now)?;
        let stored = state.store.read(
            &queue,
            self.oldest_unexpired(now),
            MAX_GET_BLOBS,
            MAX_GET_RESPONSE_BLOB_BYTES,
        )?;
        drop(state);
        let blobs = stored
            .into_iter()
            .map(|blob| IntroBlob {
                id: blob.id,
                name: intro_blob_name(&blob.bytes),
                bytes: blob.bytes,
            })
            .collect();
        Ok(ReadOutcome::Blobs(blobs))
    }

    /// Deletes the blobs `ids` of the queue and gives their bytes and their
    /// writers' shares back. The caller has verified the device key's signed
    /// confirm (PS-162, ADR 0021 section 2.11) before calling. The temporary
    /// queue of device linking has its own wired confirm,
    /// [`Self::confirm_linking`], which does not go through this function.
    ///
    /// **When the confirm is wired** (PS-162), that verification must be the
    /// same constant-work check as [`Self::read`]: the owner key comes from
    /// `queue_owner` under the state lock, the proof is verified outside the
    /// lock against the **stand-in key** when the queue has no owner (so an
    /// unbound queue costs the signature check of a bad proof and its `DENIED`
    /// cannot be told from one), the result goes through `black_box`, and the
    /// owner is looked up again before the delete (SL-PS584 F3). This function
    /// takes no key and no proof: it must only be called after that check said
    /// yes, and never on a path that skipped it.
    ///
    /// # Errors
    /// [`IntroStoreError`] when the delete fails.
    pub fn confirm(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        ids: &[IntroBlobId],
    ) -> Result<usize, IntroStoreError> {
        let queue = self.queue_keys.queue_key(account_id, device_id);
        let mut state = lock(&self.state);
        let removed = state.store.delete_blobs(&queue, ids)?;
        Ok(Self::release(&mut state, &removed))
    }
}
