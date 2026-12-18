// SPDX-License-Identifier: AGPL-3.0-only
//! The per-prefix counters of the connection ledger: three levels (the configured base
//! prefix, the IPv6 `/48` and the IPv6 `/32`), each with a handshake count and a
//! combined (handshake plus established) count and its own cap for each.
//!
//! The levels, their separate maps and the rule "check every level, then charge" are
//! [`SourceLevels`] (`connection_gate::source_levels`), the one implementation that every
//! limiter keyed on a source prefix uses; this module holds what the gate counts at each
//! level and the refusal that names its caps (ADR 0021 section 2.0).

use super::{GateLimits, Refusal};
use crate::connection_gate::source_levels::{Held, Level, SourceLevels};
use crate::connection_gate::source_prefix::SourceKeys;

/// The caps of one level and the refusals that name them.
struct Caps {
    pending: u32,
    combined: u32,
    pending_refusal: Refusal,
    combined_refusal: Refusal,
}

impl Caps {
    /// The refusal for a level that already holds `counts`, or `Ok` when one more
    /// connection fits both stages.
    fn check(&self, counts: Counts) -> Result<(), Refusal> {
        if !super::below(counts.pending, self.pending) {
            return Err(self.pending_refusal);
        }
        if !super::below(counts.combined, self.combined) {
            return Err(self.combined_refusal);
        }
        Ok(())
    }
}

/// What one key holds at one level: the connections in their handshake and the
/// connections in their handshake or established.
#[derive(Clone, Copy, Default)]
struct Counts {
    pending: usize,
    combined: usize,
}

impl Held for Counts {
    fn is_empty(&self) -> bool {
        self.pending == 0 && self.combined == 0
    }
}

/// The counters of all levels, checked and charged through [`SourceLevels`], the one
/// level rule of every limiter that counts by source prefix.
pub(super) struct PrefixCounts {
    base: Caps,
    site: Caps,
    allocation: Caps,
    levels: SourceLevels<Counts>,
}

impl PrefixCounts {
    pub(super) fn new(limits: &GateLimits) -> Self {
        Self {
            base: Caps {
                pending: limits.max_pending_per_prefix,
                combined: limits.max_incoming_per_prefix,
                pending_refusal: Refusal::PendingPerPrefix,
                combined_refusal: Refusal::PerPrefix,
            },
            site: Caps {
                pending: limits.max_pending_per_ipv6_48,
                combined: limits.max_incoming_per_ipv6_48,
                pending_refusal: Refusal::PendingPerSite,
                combined_refusal: Refusal::PerSite,
            },
            allocation: Caps {
                pending: limits.max_pending_per_ipv6_32,
                combined: limits.max_incoming_per_ipv6_32,
                pending_refusal: Refusal::PendingPerAllocation,
                combined_refusal: Refusal::PerAllocation,
            },
            levels: SourceLevels::default(),
        }
    }

    fn caps(&self, level: Level) -> &Caps {
        match level {
            Level::Base => &self.base,
            Level::Site => &self.site,
            Level::Allocation => &self.allocation,
        }
    }

    /// Whether one more connection from `keys` fits every level and stage; the first
    /// level that is full names the refusal. Nothing is charged.
    pub(super) fn check(&self, keys: SourceKeys) -> Result<(), Refusal> {
        self.levels
            .check(Some(keys), |level, counts| self.caps(level).check(counts))
    }

    /// Counts a new connection in its handshake at every level.
    pub(super) fn charge(&mut self, keys: SourceKeys) {
        self.levels.charge(Some(keys), |_, counts| {
            counts.pending += 1;
            counts.combined += 1;
        });
    }

    /// The connection left its handshake: one handshake less at every level.
    pub(super) fn release_pending(&mut self, keys: SourceKeys) {
        self.levels.release(Some(keys), |_, counts| {
            counts.pending = counts.pending.saturating_sub(1);
        });
    }

    /// The connection is gone: one connection less at every level.
    pub(super) fn release_combined(&mut self, keys: SourceKeys) {
        self.levels.release(Some(keys), |_, counts| {
            counts.combined = counts.combined.saturating_sub(1);
        });
    }

    pub(super) fn is_empty(&self) -> bool {
        self.levels.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_gate::source_prefix::{PrefixLengths, SourcePrefix};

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
