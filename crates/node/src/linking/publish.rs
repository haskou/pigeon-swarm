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
//! - 7 and 8: the three curve keys in canonical form and the derived account id
//!   (`LinkingBundle::check_keys`);
//! - 9 to 11, read only: a byte-identical retry, another bundle for a live
//!   account, the per-prefix cap;
//! - 12: the three signatures, outside every lock
//!   ([`CanonicalLinkingBundle::verify`]);
//! - 13: the commit under the lock: steps 9 to 11 checked again, the entry
//!   stored, the temporary queue bound with the witness.
//!
//! The publish rate of step 6, the stored-account lookup of step 10 and the
//! global cap of step 11 are not here: they are PS-616.
//!
//! [`CanonicalLinkingBundle::verify`]: pigeon_crypto::identity_records::linking_bundle::verified::CanonicalLinkingBundle::verify

use pigeon_crypto::identity_records::linking_bundle::{
    bundle::LinkingBundle, verified::LINKING_DEVICE_ID,
};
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
    /// `DENIED`: no prefix, a live account with other bytes, or a signature
    /// that does not verify.
    Denied,
    /// `QUOTA_EXCEEDED`: the prefix already holds its live bundles.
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
        let now_ms = self.now_ms();
        self.expire(now_ms);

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
        // Steps 7 and 8: canonical key forms, then the derived account.
        let Ok(canonical) = parsed.check_keys() else {
            return PublishOutcome::Invalid;
        };
        let account = *canonical.account_id().as_bytes();
        // Steps 9 to 11, read only, before any signature: a retry changes
        // nothing, other bytes are refused, a full prefix is refused.
        {
            let state = lock(&self.state);
            match state.duplicate(&account, canonical.as_bytes()) {
                Duplicate::SameBytes => return PublishOutcome::Applied,
                Duplicate::OtherBytes => return PublishOutcome::Denied,
                Duplicate::None => {}
            }
            if state.at_prefix_cap(&prefix) {
                return PublishOutcome::QuotaExceeded;
            }
        }
        // Step 12: the three XEdDSA verifications, outside every lock.
        let Ok(verified) = canonical.verify() else {
            return PublishOutcome::Denied;
        };
        // Step 13: steps 9 to 11 again, then store and bind in one step.
        let mut state = lock(&self.state);
        match state.commit(verified, now_ms, prefix) {
            Commit::Inserted {
                account,
                device_key,
            } => {
                self.intro
                    .open_linking_queue(&account, LINKING_DEVICE_ID, device_key);
                PublishOutcome::Applied
            }
            Commit::Applied => PublishOutcome::Applied,
            Commit::Denied => PublishOutcome::Denied,
            Commit::QuotaExceeded => PublishOutcome::QuotaExceeded,
        }
    }
}
