// SPDX-License-Identifier: AGPL-3.0-only
//! The live linking bundles of one node, in memory only (ADR 0025 §2.6.3 and
//! §2.6.7).
//!
//! The map is keyed by the **derived** temporary id of the bundle's identity
//! key (spec section 3.13.7), never by a value a request carries, and a live
//! invitation's bytes are immutable: other bytes for the same temporary id are
//! refused and the original stays (ADR 0025 §2.6.1 step 10, §2.10).
//!
//! Every entry carries the source keys that published it (the only place the
//! per-source counts can be released from) and `received_at` on the node's
//! clock, which the windows of §2.6.3 use. A native IPv6 source is counted at
//! its base prefix, its `/48` and its `/32` (ADR 0021 section 2.0, "IPv6
//! levels"); every level is checked before any is charged. Nothing here is
//! written to disk or logged.

use std::collections::HashMap;

use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_proto::mailbox_v1::{
    LinkingBundleBytes,
    limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES},
};

use super::limits::{INVITATION_WINDOW_MS, LIVE_BUNDLES_PER_PREFIX, LIVE_LIFETIME_MS};
use crate::connection_gate::{LevelCaps, SourceKeys, SourceLevels};

/// The derived temporary id of a bundle, as the map key: the `account_id`
/// field of the linking code, bundle and requests (ADR 0025 section 2.3),
/// never an `AccountId`.
pub(super) type AccountKey = [u8; ACCOUNT_ID_BYTES];

/// One live invitation: the verified bundle, the source that published it and
/// the moment the node took it (ADR 0025 §2.6.3, §2.6.7).
pub(super) struct LiveBundle {
    bundle: VerifiedLinkingBundle,
    received_at_ms: u64,
    source: SourceKeys,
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
    /// The source's slots at one of its levels or the node's global places
    /// filled meanwhile.
    QuotaExceeded,
}

/// The live invitations and the per-source counts of one node, one table per level.
pub(super) struct Registry {
    live: HashMap<AccountKey, LiveBundle>,
    per_prefix: SourceLevels<u64>,
    /// Most live invitations at each level of a source: [`LIVE_BUNDLES_PER_PREFIX`] at the
    /// base prefix and the `/48`, at the `/32` four times it and at most half of the global
    /// cap (ADR 0025 §2.6.6).
    prefix_caps: LevelCaps,
    /// Most live invitations over all sources (ADR 0025 §2.6.6).
    global_cap: usize,
}

impl Registry {
    /// No live invitation; the node holds at most `global_cap` of them.
    pub(super) fn new(global_cap: usize) -> Self {
        let total = u64::try_from(global_cap).unwrap_or(u64::MAX);
        Self {
            live: HashMap::new(),
            per_prefix: SourceLevels::default(),
            prefix_caps: LevelCaps::from_share(LIVE_BUNDLES_PER_PREFIX, Some(total)),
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

    /// Whether `source` already holds its live bundles at some level, each level checked
    /// (ADR 0025 §2.6.1 step 11, §2.6.6). Changes nothing.
    pub(super) fn at_prefix_cap(&self, source: SourceKeys) -> bool {
        self.per_prefix
            .check(Some(source), |level, held| {
                if held >= self.prefix_caps.of(level) {
                    return Err(level);
                }
                Ok(())
            })
            .is_err()
    }

    /// Whether the node already holds its global cap of live bundles (ADR 0025
    /// §2.6.1 step 11, §2.6.6).
    pub(super) fn at_global_cap(&self) -> bool {
        self.live.len() >= self.global_cap
    }

    /// The live bundles of `source` at its base prefix.
    #[cfg(test)]
    pub(super) fn prefix_live(&self, source: SourceKeys) -> u64 {
        self.live_at(source, crate::connection_gate::Level::Base)
    }

    /// The live bundles of `source` at `level`; zero for a level it has no key at.
    #[cfg(test)]
    pub(super) fn live_at(&self, source: SourceKeys, level: crate::connection_gate::Level) -> u64 {
        self.per_prefix.held_at(Some(source), level)
    }

    /// How many entries each level of the per-source table holds, in the order base, `/48`,
    /// `/32`.
    #[cfg(test)]
    pub(super) fn level_entries(&self) -> [usize; 3] {
        self.per_prefix.entries()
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
        source: SourceKeys,
    ) -> Commit {
        let temporary_id = *bundle.temporary_id().as_bytes();
        match self.duplicate(&temporary_id, bundle.as_bytes()) {
            Duplicate::SameBytes => return Commit::Applied,
            Duplicate::OtherBytes => return Commit::Denied,
            Duplicate::None => {}
        }
        if self.at_prefix_cap(source) || self.at_global_cap() {
            return Commit::QuotaExceeded;
        }
        self.live.insert(
            temporary_id,
            LiveBundle {
                bundle,
                received_at_ms,
                source,
            },
        );
        self.per_prefix.charge(Some(source), |_, held| *held += 1);
        Commit::Inserted
    }

    /// Deletes the invitation of `account`, with its counts at every level. Returns the
    /// entry, or `None` when another request deleted it first.
    pub(super) fn remove(&mut self, account: &AccountKey) -> Option<LiveBundle> {
        let live = self.live.remove(account)?;
        self.per_prefix
            .release(Some(live.source), |_, held| *held = held.saturating_sub(1));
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
}

impl LiveBundle {
    /// The bundle as the wire carries it (ADR 0025 §2.5).
    fn to_wire(&self) -> LinkingBundleBytes {
        self.bundle.to_wire()
    }
}
