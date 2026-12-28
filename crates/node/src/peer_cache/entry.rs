// SPDX-License-Identifier: AGPL-3.0-only
//! One entry of the peer cache and the stale rule (networks design
//! section 4.3.1 item 1; the constants follow Bitcoin Core's `IsTerrible`).

use libp2p::{Multiaddr, PeerId};

use crate::connection_gate::{PrefixLengths, SourcePrefix};

/// One day in milliseconds.
pub(crate) const DAY_MS: u64 = 86_400_000;

/// An entry with no success for longer than this is stale.
const STALE_AFTER_MS: u64 = 30 * DAY_MS;

/// An entry with [`STALE_FAILED_DIALS`] failures and no success for longer than
/// this is stale.
const STALE_AFTER_FAILURES_MS: u64 = 7 * DAY_MS;

/// The failed dials that make an entry stale after [`STALE_AFTER_FAILURES_MS`].
const STALE_FAILED_DIALS: u8 = 10;

/// How far ahead of the clock a success may lie before it is not believed.
const FUTURE_SLACK_MS: u64 = 10 * 60 * 1_000;

/// The prefix lengths of an address group: an IPv4 `/16` and an IPv6 `/32` (ADR 0033 NV 17),
/// with the translation forms folded to IPv4. The peer cache and the choice of relays count
/// by it.
pub(crate) const GROUP_LENGTHS: PrefixLengths = match PrefixLengths::new(16, 32) {
    Ok(lengths) => lengths,
    Err(_) => panic!("16 and 32 are valid prefix lengths"),
};

/// A peer that proved itself on a connection this node opened.
///
/// An entry is a hint of where to dial and carries no authority: every dial of
/// it is pinned to `peer_id`. It has no `Debug`: its addresses name the
/// networks this node talks to, and a log must not receive them.
#[derive(Clone, PartialEq, Eq)]
pub struct CacheEntry {
    /// The authenticated peer.
    pub peer_id: PeerId,
    /// Where it was reached, 1 to 8 addresses in dial form (each ends in
    /// `/p2p/<peer_id>`); the first one is the group of the entry.
    pub addresses: Vec<Multiaddr>,
    /// When it last proved itself, Unix milliseconds.
    pub last_success_ms: u64,
    /// The rounds in which it did not answer while another peer did.
    pub failed_dials: u8,
}

/// The group of source networks `entry` counts against, from its first address.
pub(super) fn group_of(entry: &CacheEntry) -> Option<SourcePrefix> {
    GROUP_LENGTHS.of_multiaddr(entry.addresses.first()?)
}

/// Whether `entry` is stale at `now_ms`: no success for more than 30 days, or
/// 10 failed dials and no success for more than 7 days, or a success more than
/// 10 minutes in the future. A stale entry is dialled last and leaves first; it
/// is never removed for staleness alone.
#[must_use]
pub fn is_stale(entry: &CacheEntry, now_ms: u64) -> bool {
    let age_ms = now_ms.saturating_sub(entry.last_success_ms);
    age_ms > STALE_AFTER_MS
        || (entry.failed_dials >= STALE_FAILED_DIALS && age_ms > STALE_AFTER_FAILURES_MS)
        || entry.last_success_ms > now_ms.saturating_add(FUTURE_SLACK_MS)
}
