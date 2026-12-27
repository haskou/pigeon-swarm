// SPDX-License-Identifier: AGPL-3.0-only
//! The per-prefix counters of the connection ledger: three levels (the configured base
//! prefix, the IPv6 `/48` and the IPv6 `/32`), each with a handshake count for each
//! transport and one combined count, and its own cap for each.
//!
//! A TCP handshake is in both counts from its start. A QUIC handshake is in the handshake
//! count alone, because its source address is a claim until the handshake ends; the
//! ledger checks and charges the combined count then. A handshake in the slot of a listed
//! address is in neither count until it is done.
//!
//! The levels, their separate maps and the rule "check every level, then charge" are
//! [`SourceLevels`] (`connection_gate::source_levels`), the one implementation that every
//! limiter keyed on a source prefix uses; this module holds what the gate counts at each
//! level and the refusal that names its caps (ADR 0021 section 2.0).

use super::{GateLimits, Refusal, Transport};
use crate::connection_gate::source_levels::{Held, Level, SourceLevels};
use crate::connection_gate::source_prefix::SourceKeys;

/// The caps of one level and the refusals that name them. The handshake cap holds for
/// each transport.
struct Caps {
    pending: u32,
    combined: u32,
    pending_refusal: Refusal,
    combined_refusal: Refusal,
}

impl Caps {
    /// Whether a level that holds `counts` takes one more handshake over `transport`.
    fn check_handshake(&self, counts: Counts, transport: Transport) -> Result<(), Refusal> {
        let pending = match transport {
            Transport::Tcp => counts.pending_tcp,
            Transport::Quic => counts.pending_quic,
        };
        if !super::below(pending, self.pending) {
            return Err(self.pending_refusal);
        }
        match transport {
            Transport::Tcp => self.check_combined(counts),
            Transport::Quic => Ok(()),
        }
    }

    /// Whether a level that holds `counts` takes one more finished connection, with the
    /// TCP handshakes in progress left out of the count.
    fn check_finished(&self, counts: Counts) -> Result<(), Refusal> {
        self.check_combined(Counts {
            combined: counts.combined.saturating_sub(counts.pending_tcp),
            ..counts
        })
    }

    /// Whether a level that holds `counts` takes one more connection.
    fn check_combined(&self, counts: Counts) -> Result<(), Refusal> {
        if !super::below(counts.combined, self.combined) {
            return Err(self.combined_refusal);
        }
        Ok(())
    }
}

/// What one key holds at one level: the handshakes of each transport, and the
/// connections that count against its share: TCP in its handshake or established, QUIC
/// established.
#[derive(Clone, Copy, Default)]
struct Counts {
    pending_tcp: usize,
    pending_quic: usize,
    combined: usize,
}

impl Held for Counts {
    fn is_empty(&self) -> bool {
        self.pending_tcp == 0 && self.pending_quic == 0 && self.combined == 0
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

    /// Whether one more handshake from `keys` over `transport` fits every level; the
    /// first level that is full names the refusal. Nothing is charged.
    pub(super) fn check_handshake(
        &self,
        keys: SourceKeys,
        transport: Transport,
    ) -> Result<(), Refusal> {
        self.levels.check(Some(keys), |level, counts| {
            self.caps(level).check_handshake(counts, transport)
        })
    }

    /// Counts a new handshake at every level.
    pub(super) fn charge_handshake(&mut self, keys: SourceKeys, transport: Transport) {
        self.levels.charge(Some(keys), |_, counts| match transport {
            Transport::Tcp => {
                counts.pending_tcp += 1;
                counts.combined += 1;
            }
            Transport::Quic => counts.pending_quic += 1,
        });
    }

    /// The handshake is over, however it ended: everything it was charged is given back.
    pub(super) fn release_handshake(&mut self, keys: SourceKeys, transport: Transport) {
        self.levels
            .release(Some(keys), |_, counts| match transport {
                Transport::Tcp => {
                    counts.pending_tcp = counts.pending_tcp.saturating_sub(1);
                    counts.combined = counts.combined.saturating_sub(1);
                }
                Transport::Quic => counts.pending_quic = counts.pending_quic.saturating_sub(1),
            });
    }

    /// Whether one more connection from `keys` fits its share at every level; the first
    /// level that is full names the refusal. Nothing is charged.
    pub(super) fn check_combined(&self, keys: SourceKeys) -> Result<(), Refusal> {
        self.levels.check(Some(keys), |level, counts| {
            self.caps(level).check_combined(counts)
        })
    }

    /// Whether one more connection from `keys` fits beside the finished ones of its prefix at
    /// every level; the first level that is full names the refusal. Handshakes in progress
    /// do not count: they prove nothing, so strangers could fill the share with them.
    /// Nothing is charged.
    pub(super) fn check_finished(&self, keys: SourceKeys) -> Result<(), Refusal> {
        self.levels.check(Some(keys), |level, counts| {
            self.caps(level).check_finished(counts)
        })
    }

    /// Counts an established connection at every level.
    pub(super) fn charge_combined(&mut self, keys: SourceKeys) {
        self.levels.charge(Some(keys), |_, counts| {
            counts.combined += 1;
        });
    }

    /// An established connection closed: one connection less at every level.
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
        max_pending_quic: 100,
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

    #[test]
    fn counters_with_only_combined_entries_are_not_empty() {
        let mut counts = PrefixCounts::new(&LIMITS);
        assert!(counts.is_empty());
        counts.charge_combined(keys(16));
        assert!(!counts.is_empty());
        counts.release_combined(keys(16));
        assert!(counts.is_empty());
    }

    #[test]
    fn counters_are_not_empty_while_any_one_level_holds_an_entry() {
        for transport in [Transport::Tcp, Transport::Quic] {
            for kept in ["base", "site", "allocation"] {
                let mut counts = PrefixCounts::new(&LIMITS);
                counts.charge_handshake(keys(16), transport);
                counts.release_handshake(all_but(keys(16), kept), transport);
                assert!(
                    !counts.is_empty(),
                    "{kept} still holds the {transport:?} handshake"
                );
            }
        }
    }
}
