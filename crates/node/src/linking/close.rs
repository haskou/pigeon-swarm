// SPDX-License-Identifier: AGPL-3.0-only
//! `CloseLinking` and its `LINKING_CLOSE` challenge (ADR 0025 §2.6.5).
//!
//! The new device withdraws its invitation with an `XEdDSA` proof by the
//! temporary device key over a node-bound message. In order:
//!
//! 1. the nonce: a `LINKING_CLOSE` challenge for the intro queue key of
//!    (temporary account, 1), issued to the same authenticated peer, unexpired
//!    — and spent whatever the rest of the request answers;
//! 2. a live bundle for the account;
//! 3. the proof under the device key of that bundle, with a canonical scalar;
//! 4. the delete of §2.6.3: bundle, prefix slot, binding and blobs.
//!
//! A close is never needed for safety — the grace deletes everything — but it
//! frees the prefix's slot early and makes "withdrawn together with the QR"
//! true at the node.

use libp2p::PeerId;
use pigeon_crypto::identity_records::linking_bundle::{
    close_proof::LinkingCloseProof, verified::LINKING_DEVICE_ID,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{ChallengePurpose, CloseLinking, IntroQueueKey},
};

use super::{LinkingService, linking_queue_key};
use crate::{challenge::Asker, store::lock};

/// The answer to `CloseLinking`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum CloseOutcome {
    /// The invitation, its binding and its blobs are gone.
    Closed,
    /// `DENIED`: a foreign, spent or expired nonce, no live bundle, or a proof
    /// that does not verify.
    Denied,
}

impl LinkingService {
    /// A `LINKING_CLOSE` nonce for `queue`, for any queue key: issuing tells
    /// nothing about which invitations exist (ADR 0025 §2.6.5).
    #[must_use]
    pub fn issue_close_challenge(
        &self,
        queue: &IntroQueueKey,
        asker: &Asker,
    ) -> Option<ChallengeNonce> {
        if !self.serves_linking() {
            return None;
        }
        self.challenges
            .issue(ChallengePurpose::LinkingClose, queue.as_bytes(), asker)
    }

    /// Closes the invitation of `close.account_id` (ADR 0025 §2.6.5).
    pub fn close(&self, close: &CloseLinking, local: &PeerId, remote: &PeerId) -> CloseOutcome {
        if !self.serves_linking() {
            return CloseOutcome::Denied;
        }
        let now_ms = self.lifetimes.now_ms();
        self.lifetimes.expire(now_ms);

        // Step 2: the nonce first. It is spent by this try, whatever follows.
        let queue = linking_queue_key(&close.account_id);
        if !self.challenges.redeem(
            &close.challenge_nonce,
            ChallengePurpose::LinkingClose,
            queue.as_bytes(),
            remote,
        ) {
            return CloseOutcome::Denied;
        }
        // Step 3: a live bundle, and its proof, verified outside the lock.
        let bundle = {
            let state = lock(&self.lifetimes.state);
            let Some(live) = state.get(&close.account_id) else {
                return CloseOutcome::Denied;
            };
            live.bundle().clone()
        };
        let Ok(proof) = LinkingCloseProof::from_bytes(&close.auth_proof) else {
            return CloseOutcome::Denied;
        };
        let node_peer_id = local.to_bytes();
        if proof
            .verify(&bundle, &node_peer_id, &close.challenge_nonce)
            .is_err()
        {
            return CloseOutcome::Denied;
        }
        // Step 4: the delete, one step under the registry lock with the prefix
        // count, the binding and the blobs. A racing close that deleted the
        // entry first wins; this one answers `DENIED`.
        let mut state = lock(&self.lifetimes.state);
        if state.remove(&close.account_id).is_none() {
            return CloseOutcome::Denied;
        }
        self.lifetimes.delete_queue(&close.account_id);
        CloseOutcome::Closed
    }
}

const _: () = assert!(LINKING_DEVICE_ID == 1);
