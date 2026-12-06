// SPDX-License-Identifier: AGPL-3.0-only
//! The live linking bundles of one node, in memory only (ADR 0025 §2.6.3 and
//! §2.6.7).
//!
//! The map is keyed by the **derived** temporary id of the bundle's identity
//! key (spec section 3.13.7), never by a value a request carries, and a live
//! invitation's bytes are immutable: other bytes for the same temporary id are
//! refused and the original stays (ADR 0025 §2.6.1 step 10, §2.10).
//!
//! Every entry carries the source prefix that published it (the only place the
//! per-prefix count can be released from) and `received_at` on the node's
//! clock, which the windows of §2.6.3 use. Nothing here is written to disk or
//! logged.

use std::collections::HashMap;

use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_proto::mailbox_v1::{
    LinkingBundleBytes,
    limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES},
};

use super::limits::{INVITATION_WINDOW_MS, LIVE_BUNDLES_PER_PREFIX, LIVE_LIFETIME_MS};
use crate::connection_gate::SourcePrefix;

/// The derived temporary id of a bundle, as the map key: the `account_id`
/// field of the linking code, bundle and requests (ADR 0025 section 2.3),
/// never an `AccountId`.
pub(super) type AccountKey = [u8; ACCOUNT_ID_BYTES];

/// One live invitation: the verified bundle, the prefix that published it and
/// the moment the node took it (ADR 0025 §2.6.3, §2.6.7).
pub(super) struct LiveBundle {
    bundle: VerifiedLinkingBundle,
    received_at_ms: u64,
    prefix: SourcePrefix,
}

impl LiveBundle {
    /// The witness, verified before the entry was made.
    pub(super) const fn bundle(&self) -> &VerifiedLinkingBundle {
        &self.bundle
    }

    /// The bundle bytes exactly as published (ADR 0025 §2.6.2).
    pub(super) fn bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        self.bundle.as_bytes()
    }

    /// Whether `FetchLinkingBundle` serves this invitation at `now_ms`: the
    /// half-open invitation window of ADR 0025 §2.6.3.
    pub(super) const fn fetchable_at(&self, now_ms: u64) -> bool {
        now_ms < self.received_at_ms.saturating_add(INVITATION_WINDOW_MS)
    }

    /// Whether the whole invitation is over at `now_ms`: the invitation window
    /// and the grace of ADR 0025 §2.6.3.
    const fn expired_at(&self, now_ms: u64) -> bool {
        now_ms >= self.received_at_ms.saturating_add(LIVE_LIFETIME_MS)
    }
}

/// What a publish finds for its derived account, before any signature is
/// verified (ADR 0025 §2.6.1 steps 9 and 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Duplicate {
    /// No live bundle for this account.
    None,
    /// The live bundle has exactly these bytes: a retry, answered as applied.
    SameBytes,
    /// The live bundle has other bytes: the account is taken, `DENIED`.
    OtherBytes,
}

/// The commit of a verified bundle under the lock (ADR 0025 §2.6.1 step 13):
/// steps 9 to 11 checked again, then the entry and its prefix count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Commit {
    /// Stored: the queue is bound with the witness the caller still holds.
    Inserted,
    /// A byte-identical retry raced in first: answered as applied, unchanged.
    Applied,
    /// Another bundle took the account meanwhile.
    Denied,
    /// The prefix's slots or the node's global places filled meanwhile.
    QuotaExceeded,
}

/// The live invitations and the per-prefix counts of one node.
pub(super) struct Registry {
    live: HashMap<AccountKey, LiveBundle>,
    per_prefix: HashMap<SourcePrefix, usize>,
    /// Most live invitations over all prefixes (ADR 0025 §2.6.6).
    global_cap: usize,
}

impl Registry {
    /// No live invitation; the node holds at most `global_cap` of them.
    pub(super) fn new(global_cap: usize) -> Self {
        Self {
            live: HashMap::new(),
            per_prefix: HashMap::new(),
            global_cap,
        }
    }

    /// How a live account compares with `bytes` (ADR 0025 §2.6.1 steps 9 and
    /// 10).
    pub(super) fn duplicate(
        &self,
        account: &AccountKey,
        bytes: &[u8; LINKING_BUNDLE_BYTES],
    ) -> Duplicate {
        match self.live.get(account) {
            None => Duplicate::None,
            Some(live) if live.bytes() == bytes => Duplicate::SameBytes,
            Some(_) => Duplicate::OtherBytes,
        }
    }

    /// Whether `prefix` already holds [`LIVE_BUNDLES_PER_PREFIX`] live bundles
    /// (ADR 0025 §2.6.1 step 11, §2.6.6).
    pub(super) fn at_prefix_cap(&self, prefix: &SourcePrefix) -> bool {
        self.prefix_live(prefix) >= LIVE_BUNDLES_PER_PREFIX
    }

    /// Whether the node already holds its global cap of live bundles (ADR 0025
    /// §2.6.1 step 11, §2.6.6).
    pub(super) fn at_global_cap(&self) -> bool {
        self.live.len() >= self.global_cap
    }

    /// The live bundles of `prefix`.
    pub(super) fn prefix_live(&self, prefix: &SourcePrefix) -> usize {
        self.per_prefix.get(prefix).copied().unwrap_or(0)
    }

    /// How many invitations this node holds.
    pub(super) fn live_count(&self) -> usize {
        self.live.len()
    }

    /// The live bundle of `account`, if any.
    pub(super) fn get(&self, account: &AccountKey) -> Option<&LiveBundle> {
        self.live.get(account)
    }

    /// The bundle served for `account` at `now_ms`: only inside the invitation
    /// window (ADR 0025 §2.6.4).
    pub(super) fn fetchable(
        &self,
        account: &AccountKey,
        now_ms: u64,
    ) -> Option<LinkingBundleBytes> {
        self.live
            .get(account)
            .filter(|live| live.fetchable_at(now_ms))
            .map(LiveBundle::to_wire)
    }

    /// Steps 9 to 11 again under the lock, then the insert (ADR 0025 §2.6.1
    /// step 13). The caller binds the queue on [`Commit::Inserted`].
    pub(super) fn commit(
        &mut self,
        bundle: VerifiedLinkingBundle,
        received_at_ms: u64,
        prefix: SourcePrefix,
    ) -> Commit {
        let temporary_id = *bundle.temporary_id().as_bytes();
        match self.duplicate(&temporary_id, bundle.as_bytes()) {
            Duplicate::SameBytes => return Commit::Applied,
            Duplicate::OtherBytes => return Commit::Denied,
            Duplicate::None => {}
        }
        if self.at_prefix_cap(&prefix) || self.at_global_cap() {
            return Commit::QuotaExceeded;
        }
        self.live.insert(
            temporary_id,
            LiveBundle {
                bundle,
                received_at_ms,
                prefix,
            },
        );
        *self.per_prefix.entry(prefix).or_insert(0) += 1;
        Commit::Inserted
    }

    /// Deletes the invitation of `account`, with its prefix count. Returns the
    /// entry, or `None` when another request deleted it first.
    pub(super) fn remove(&mut self, account: &AccountKey) -> Option<LiveBundle> {
        let live = self.live.remove(account)?;
        self.release_prefix(live.prefix);
        Some(live)
    }

    /// Deletes every invitation whose grace ended at `now_ms` and returns
    /// their accounts, so the caller can delete the bindings and the blobs
    /// (ADR 0025 §2.6.3).
    pub(super) fn take_expired(&mut self, now_ms: u64) -> Vec<AccountKey> {
        let expired: Vec<AccountKey> = self
            .live
            .iter()
            .filter(|(_, live)| live.expired_at(now_ms))
            .map(|(account, _)| *account)
            .collect();
        for account in &expired {
            self.remove(account);
        }
        expired
    }

    fn release_prefix(&mut self, prefix: SourcePrefix) {
        if let Some(count) = self.per_prefix.get_mut(&prefix) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_prefix.remove(&prefix);
            }
        }
    }
}

impl LiveBundle {
    /// The bundle as the wire carries it (ADR 0025 §2.5).
    fn to_wire(&self) -> LinkingBundleBytes {
        self.bundle.to_wire()
    }
}
