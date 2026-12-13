// SPDX-License-Identifier: AGPL-3.0-only
//! The per-prefix counters of the connection ledger: three levels (the configured base
//! prefix, the IPv6 `/48` and the IPv6 `/32`), each with a handshake count and a
//! combined (handshake plus established) count and its own cap for each.
//!
//! Every level has its own maps: `2001:db8::/56` and `2001:db8::/48` mask to the same
//! bits, so one shared map would merge two levels. The keys are chosen by the remote
//! party, so the maps keep the default `SipHash` of `HashMap`. A refusal charges
//! nothing, and a map holds no zero entry, so each map stays at or below the number of
//! open connections (ADR 0021 section 2.0).

use std::collections::HashMap;

use super::{GateLimits, Refusal};
use crate::connection_gate::source_prefix::{SourceKeys, SourcePrefix};

/// The caps of one level and the refusals that name them.
struct Caps {
    pending: u32,
    combined: u32,
    pending_refusal: Refusal,
    combined_refusal: Refusal,
}

/// The counts of one level.
struct Level {
    caps: Caps,
    pending: HashMap<SourcePrefix, usize>,
    combined: HashMap<SourcePrefix, usize>,
}

impl Level {
    fn new(caps: Caps) -> Self {
        Self {
            caps,
            pending: HashMap::new(),
            combined: HashMap::new(),
        }
    }

    fn check(&self, key: SourcePrefix) -> Result<(), Refusal> {
        if !super::below(
            self.pending.get(&key).copied().unwrap_or(0),
            self.caps.pending,
        ) {
            return Err(self.caps.pending_refusal);
        }
        if !super::below(
            self.combined.get(&key).copied().unwrap_or(0),
            self.caps.combined,
        ) {
            return Err(self.caps.combined_refusal);
        }
        Ok(())
    }

    fn charge(&mut self, key: SourcePrefix) {
        *self.pending.entry(key).or_insert(0) += 1;
        *self.combined.entry(key).or_insert(0) += 1;
    }

    fn release_pending(&mut self, key: SourcePrefix) {
        decrement(&mut self.pending, key);
    }

    fn release_combined(&mut self, key: SourcePrefix) {
        decrement(&mut self.combined, key);
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.combined.is_empty()
    }
}

/// One count less for `key`, and no entry once it reaches zero.
fn decrement(counts: &mut HashMap<SourcePrefix, usize>, key: SourcePrefix) {
    if let Some(count) = counts.get_mut(&key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

/// The counters of all levels, in the order the checks run: base, `/48`, `/32`.
pub(super) struct PrefixCounts {
    levels: [Level; 3],
}

/// The key of a source at each level, in the order of [`PrefixCounts::levels`]: the one
/// list that every check, charge and release goes through, so a level is never charged
/// without being checked. A level with no key is skipped.
fn level_keys(keys: SourceKeys) -> [Option<SourcePrefix>; 3] {
    [Some(keys.base), keys.site, keys.allocation]
}

impl PrefixCounts {
    pub(super) fn new(limits: &GateLimits) -> Self {
        Self {
            levels: [
                Level::new(Caps {
                    pending: limits.max_pending_per_prefix,
                    combined: limits.max_incoming_per_prefix,
                    pending_refusal: Refusal::PendingPerPrefix,
                    combined_refusal: Refusal::PerPrefix,
                }),
                Level::new(Caps {
                    pending: limits.max_pending_per_ipv6_48,
                    combined: limits.max_incoming_per_ipv6_48,
                    pending_refusal: Refusal::PendingPerSite,
                    combined_refusal: Refusal::PerSite,
                }),
                Level::new(Caps {
                    pending: limits.max_pending_per_ipv6_32,
                    combined: limits.max_incoming_per_ipv6_32,
                    pending_refusal: Refusal::PendingPerAllocation,
                    combined_refusal: Refusal::PerAllocation,
                }),
            ],
        }
    }

    /// The levels `keys` has a key for, with that key.
    fn keyed(&self, keys: SourceKeys) -> impl Iterator<Item = (&Level, SourcePrefix)> {
        self.levels
            .iter()
            .zip(level_keys(keys))
            .filter_map(|(level, key)| key.map(|key| (level, key)))
    }

    /// The same, to change the counts.
    fn keyed_mut(&mut self, keys: SourceKeys) -> impl Iterator<Item = (&mut Level, SourcePrefix)> {
        self.levels
            .iter_mut()
            .zip(level_keys(keys))
            .filter_map(|(level, key)| key.map(|key| (level, key)))
    }

    /// Whether one more connection from `keys` fits every level and stage; the first
    /// level that is full names the refusal. Nothing is charged.
    pub(super) fn check(&self, keys: SourceKeys) -> Result<(), Refusal> {
        self.keyed(keys)
            .try_for_each(|(level, key)| level.check(key))
    }

    /// Counts a new connection in its handshake at every level.
    pub(super) fn charge(&mut self, keys: SourceKeys) {
        for (level, key) in self.keyed_mut(keys) {
            level.charge(key);
        }
    }

    /// The connection left its handshake: one handshake less at every level.
    pub(super) fn release_pending(&mut self, keys: SourceKeys) {
        for (level, key) in self.keyed_mut(keys) {
            level.release_pending(key);
        }
    }

    /// The connection is gone: one connection less at every level.
    pub(super) fn release_combined(&mut self, keys: SourceKeys) {
        for (level, key) in self.keyed_mut(keys) {
            level.release_combined(key);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.levels.iter().all(Level::is_empty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_gate::source_prefix::PrefixLengths;

    const LIMITS: GateLimits = GateLimits {
        max_pending_incoming: 100,
        max_established_incoming: 100,
        max_established_per_peer: 100,
        max_incoming_per_prefix: 100,
        max_pending_per_prefix: 100,
        max_pending_per_ipv6_48: 100,
        max_incoming_per_ipv6_48: 100,
        max_pending_per_ipv6_32: 100,
        max_incoming_per_ipv6_32: 100,
        peer_reserved_slots: 0,
        handshake_timeout: std::time::Duration::from_secs(5),
        prefixes: match PrefixLengths::new(32, 56) {
            Ok(prefixes) => prefixes,
            Err(_) => panic!("valid prefix lengths"),
        },
    };

    fn keys(base: u128) -> SourceKeys {
        SourceKeys {
            base: SourcePrefix::V6(base),
            site: Some(SourcePrefix::V6(base + 1)),
            allocation: Some(SourcePrefix::V6(base + 2)),
        }
    }

    /// Keys that leave one level of `keys` alone: `kept` is `base`, `site` or
    /// `allocation`, and every other level is released.
    fn all_but(keys: SourceKeys, kept: &str) -> SourceKeys {
        SourceKeys {
            // A base that was never charged: releasing it changes nothing.
            base: if kept == "base" {
                SourcePrefix::V6(u128::MAX)
            } else {
                keys.base
            },
            site: if kept == "site" { None } else { keys.site },
            allocation: if kept == "allocation" {
                None
            } else {
                keys.allocation
            },
        }
    }

    fn released(mut counts: PrefixCounts, keys: SourceKeys) -> PrefixCounts {
        counts.release_pending(keys);
        counts.release_combined(keys);
        counts
    }

    #[test]
    fn counters_with_only_combined_entries_are_not_empty() {
        let mut counts = PrefixCounts::new(&LIMITS);
        assert!(counts.is_empty());
        counts.charge(keys(16));
        assert!(!counts.is_empty());
        // After the handshake only the combined counts are left.
        counts.release_pending(keys(16));
        assert!(!counts.is_empty());
        counts.release_combined(keys(16));
        assert!(counts.is_empty());
    }

    #[test]
    fn counters_are_not_empty_while_any_one_level_holds_an_entry() {
        for kept in ["base", "site", "allocation"] {
            let mut counts = PrefixCounts::new(&LIMITS);
            counts.charge(keys(16));
            let counts = released(counts, all_but(keys(16), kept));
            assert!(!counts.is_empty(), "{kept} still holds the connection");
        }
    }
}
