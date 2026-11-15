// SPDX-License-Identifier: AGPL-3.0-only
//! `PublishLinkingBundle`: the order of ADR 0025 §2.6.1.
//!
//! Cheap before expensive, counters and lookups before any signature, the same
//! order on every node. The numbers are the steps of the ADR:
//!
//! - 2 and 3: the structure of the bundle: exactly 1 881 bytes, version `0x01`,
//!   the type bytes of the four keys and the registration id in `1..=0x3FFC`
//!   (`LinkingBundle::parse`, the one place those checks live);
//! - 4: `created_at_ms` inside `W` of the node's clock, otherwise
//!   [`PublishOutcome::TimestampRefused`] with the node's time;
//! - 5: the requester has a source prefix, otherwise `DENIED`;
//! - 6: one token of the publish rate of the source prefix, otherwise
//!   `QUOTA_EXCEEDED`. The token is spent whatever steps 7 to 13 answer, and
//!   steps 1 to 5 spend none;
//! - 7 and 8: the three curve keys in canonical form and the derived temporary
//!   id (`LinkingBundle::check_keys`; spec section 3.13.7: the classical-only
//!   formula, never an `AccountId`);
//! - 9 to 11, read only: a byte-identical retry, another bundle for a live
//!   temporary id or an `IdentityDoc` stored under the same 32 bytes
//!   (`DENIED`), the per-prefix cap, the global cap and the earmark
//!   (`QUOTA_EXCEEDED`). The earmark is the 256 KiB of the linking reserve each
//!   live invitation holds (ADR 0025 R8): an invitation the reserve cannot hold
//!   is refused here, not at `PutIntro` after the user typed the password;
//! - 12: the three signatures, outside every lock
//!   ([`CanonicalLinkingBundle::verify`]);
//! - 13: the commit under the lock: steps 9 to 11 checked again, the entry
//!   stored, the temporary queue earmarked and bound with the witness. When the
//!   earmark no longer fits (another queue filled the reserve meanwhile) the
//!   entry is taken back and the answer is `QUOTA_EXCEEDED`.
//!
//! The stored-account lookup of step 10 runs outside the registry lock, and
//! step 13 does not repeat it: an `IdentityDoc` stored while a bundle is live
//! does not unbind the queue before its expiry (ND4, producer ruling
//! 2026-10-26).
//!
//! [`CanonicalLinkingBundle::verify`]: pigeon_crypto::identity_records::linking_bundle::verified::CanonicalLinkingBundle::verify

use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_proto::mailbox_v1::LinkingBundleBytes;

use super::{
    LinkingService,
    registry::{Commit, Duplicate},
};
use crate::connection_gate::SourcePrefix;
use crate::store::lock;

/// The answer to `PublishLinkingBundle`, before it becomes a wire response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum PublishOutcome {
    /// The bundle is stored and its queue is bound (or it already was, a
    /// byte-identical retry).
    Applied,
    /// `INVALID`: a structure, key-form or length failure (ADR 0025 §2.6.1
    /// steps 2, 3 and 7).
    Invalid,
    /// `DENIED`: no prefix, a live account with other bytes, an account with a
    /// stored `IdentityDoc` (or a lookup that failed), or a signature that does
    /// not verify.
    Denied,
    /// `QUOTA_EXCEEDED`: the publish rate of the prefix is spent, the prefix
    /// already holds its live bundles, the node holds its global cap or the
    /// linking reserve has no 256 KiB free to earmark for the invitation.
    QuotaExceeded,
    /// `TimestampRefusedResponse`: `created_at_ms` outside `W`, with the node's
    /// time so the new device can sign again.
    TimestampRefused {
        /// The node's clock, milliseconds since the Unix epoch.
        node_time_ms: u64,
    },
}

impl LinkingService {
    /// Publishes a temporary bundle (ADR 0025 §2.6.1). A refusal stores
    /// nothing and binds nothing; only a [`VerifiedLinkingBundle`] reaches
    /// [`IntroService::open_linking_queue`].
    ///
    /// [`VerifiedLinkingBundle`]: pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle
    /// [`IntroService::open_linking_queue`]: crate::intro::IntroService::open_linking_queue
    pub fn publish(
        &self,
        bundle: &LinkingBundleBytes,
        source: Option<SourcePrefix>,
    ) -> PublishOutcome {
        if !self.serves_linking() {
            return PublishOutcome::Denied;
        }
        let now_ms = self.lifetimes.now_ms();
        self.lifetimes.expire(now_ms);

        // Steps 2 and 3: length, version, type bytes, registration id.
        let Ok(parsed) = LinkingBundle::parse(bundle.as_bytes()) else {
            return PublishOutcome::Invalid;
        };
        // Step 4: the time window, on the node's clock (ND2, ND3).
        if self
            .window
            .check(now_ms, parsed.created_at_ms(), false)
            .is_err()
        {
            return PublishOutcome::TimestampRefused {
                node_time_ms: now_ms,
            };
        }
        // Step 5: a connection without an IP prefix is refused.
        let Some(prefix) = source else {
            return PublishOutcome::Denied;
        };
        // Step 6: the token, spent from here on whatever the answer.
        if !lock(&self.lifetimes.rates).take(prefix, now_ms) {
            return PublishOutcome::QuotaExceeded;
        }
        // Steps 7 and 8: canonical key forms, then the derived temporary id.
        let Ok(canonical) = parsed.check_keys() else {
            return PublishOutcome::Invalid;
        };
        let temporary_id = *canonical.temporary_id().as_bytes();
        // Steps 9 and 10, read only, before any signature: a retry changes
        // nothing, other bytes for a live temporary id are refused.
        match lock(&self.lifetimes.state).duplicate(&temporary_id, canonical.as_bytes()) {
            Duplicate::SameBytes => return PublishOutcome::Applied,
            Duplicate::OtherBytes => return PublishOutcome::Denied,
            Duplicate::None => {}
        }
        // Step 10, the stored half, outside every lock: a lookup that cannot
        // answer is a refusal, not "no account". A temporary id and an
        // `AccountId` come from different hash inputs (spec section 3.13.7),
        // so this is defence in depth (ADR 0025 §2.6.1 step 10).
        if self
            .accounts
            .has_identity_doc(&temporary_id)
            .unwrap_or(true)
        {
            return PublishOutcome::Denied;
        }
        // Step 11, read only: the prefix cap, the global cap and the earmark.
        {
            let state = lock(&self.lifetimes.state);
            if state.at_prefix_cap(&prefix) || state.at_global_cap() {
                return PublishOutcome::QuotaExceeded;
            }
            if !self.intro.has_linking_room() {
                return PublishOutcome::QuotaExceeded;
            }
        }
        // Step 12: the three XEdDSA verifications, outside every lock.
        let Ok(verified) = canonical.verify() else {
            return PublishOutcome::Denied;
        };
        // Step 13: steps 9 to 11 again, then store and bind in one step.
        let mut state = lock(&self.lifetimes.state);
        match state.commit(verified.clone(), now_ms, prefix) {
            Commit::Inserted => {
                if self.intro.earmark_linking_queue(&verified).is_err() {
                    // The reserve filled between step 11 and now: nothing is
                    // bound, so the entry must not outlive the refusal.
                    state.remove(verified.temporary_id().as_bytes());
                    return PublishOutcome::QuotaExceeded;
                }
                self.intro.open_linking_queue(&verified);
                PublishOutcome::Applied
            }
            Commit::Applied => PublishOutcome::Applied,
            Commit::Denied => PublishOutcome::Denied,
            Commit::QuotaExceeded => PublishOutcome::QuotaExceeded,
        }
    }
}
