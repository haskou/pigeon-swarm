// SPDX-License-Identifier: AGPL-3.0-only
//! The share of the mailbox slots that one source key may take on a node with
//! open admission (ADR 0021 section 2.3.1): what a flood from one prefix can
//! fill is bounded, and another prefix still registers.
//!
//! The key is the source key of the `Register` rate limiter (`Option<SourceKeys>`),
//! so any change of how sources are grouped moves both by construction; a request
//! with no IP source counts under one shared key and is not exempt. The share
//! of a base prefix is `S = min(max_mailboxes, max(F, floor(max_mailboxes / d)))`, `F`
//! being [`SHARE_FLOOR`] and `d` the validated [`PrefixDivisor`]; a native IPv6 source
//! also counts at its `/48` (the same `S` and `F`) and at its `/32` (four times each, at most
//! half of `max_mailboxes`), see `share_caps_of`. Every level is checked before any is
//! charged. The counts live in memory only, behind the store lock that spans the decision and
//! the write transaction, and are charged on every level after the commit returned `Ok`.
//! After a restart every held mailbox has an unknown source: the allowance of each level
//! drops by what was held, down to the floor of the level (`unknown_share::allowance_at`), so
//! a source holds at most `S_L + R x F_L` mailboxes at a level over `R` restarts.

use std::{collections::HashMap, fmt, num::NonZeroU64};

use pigeon_proto::mailbox_id::MailboxId;

use crate::{
    connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels},
    intro::unknown_share::allowance_at,
};

/// `F`, the least share of a key: the 16 connections per prefix of ADR 0021
/// section 2.0 divided by the 2 connections per device of ADR 0021 section
/// 2.13.1, so a prefix can always register the devices of one site.
pub const SHARE_FLOOR: u64 = 8;

/// The least `--mailbox-prefix-divisor`.
pub const MIN_PREFIX_DIVISOR: u32 = 2;
/// The greatest `--mailbox-prefix-divisor`.
pub const MAX_PREFIX_DIVISOR: u32 = 1_024;
/// The default `--mailbox-prefix-divisor`: one source key may take 1/64 of the
/// slots, the introduction share of ADR 0021 section 2.7.1.
pub const DEFAULT_PREFIX_DIVISOR: u32 = 64;

/// Why `--mailbox-prefix-divisor` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("--mailbox-prefix-divisor must be {MIN_PREFIX_DIVISOR} to {MAX_PREFIX_DIVISOR}")]
pub struct PrefixDivisorError;

/// The validated divisor of `--mailbox-prefix-divisor`: the share of one source
/// key is `max_mailboxes` over this, at least [`SHARE_FLOOR`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixDivisor(u32);

impl PrefixDivisor {
    /// The default, [`DEFAULT_PREFIX_DIVISOR`].
    pub const DEFAULT: Self = Self(DEFAULT_PREFIX_DIVISOR);

    /// A divisor from the setting.
    ///
    /// # Errors
    /// [`PrefixDivisorError`] outside [`MIN_PREFIX_DIVISOR`] to [`MAX_PREFIX_DIVISOR`].
    pub const fn new(divisor: u32) -> Result<Self, PrefixDivisorError> {
        if divisor < MIN_PREFIX_DIVISOR || divisor > MAX_PREFIX_DIVISOR {
            return Err(PrefixDivisorError);
        }
        Ok(Self(divisor))
    }

    /// The divisor.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for PrefixDivisor {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// `S`: the mailboxes one source key may take in a process that has not
/// restarted since the node was empty.
#[must_use]
pub fn share_of(max_mailboxes: NonZeroU64, divisor: PrefixDivisor) -> u64 {
    let even = max_mailboxes.get() / u64::from(divisor.get());
    even.max(SHARE_FLOOR).min(max_mailboxes.get())
}

/// The share of one source at each of its levels: `S` at the base prefix and the `/48`, and
/// at the `/32` four times it, at most half of `max_mailboxes` (ADR 0021 section 2.0, "IPv6
/// levels"). The floor of each level follows the same rule from [`SHARE_FLOOR`].
#[must_use]
pub(crate) fn share_caps_of(max_mailboxes: NonZeroU64, divisor: PrefixDivisor) -> LevelCaps {
    LevelCaps::from_share(share_of(max_mailboxes, divisor), Some(max_mailboxes.get()))
}

/// The mailboxes this process admitted, per source key and level, and how many mailboxes
/// were already held when it started. Not a store of its own: the registry
/// adapter keeps one behind its lock.
#[derive(Default)]
pub struct PrefixShare {
    /// Mailboxes held that this process did not admit (`U`).
    unknown_held: u64,
    held_by_source: SourceLevels<u64>,
    source_of: HashMap<MailboxId, Option<SourceKeys>>,
}

/// Shows how many keys and mailboxes are counted, never one of them.
impl fmt::Debug for PrefixShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixShare")
            .field("unknown_held", &self.unknown_held)
            .field("sources", &self.held_by_source.entries())
            .field("mailboxes", &self.source_of.len())
            .finish()
    }
}

impl PrefixShare {
    /// The state of a process that starts with `held` mailboxes in the registry.
    #[must_use]
    pub fn after_restart(held: u64) -> Self {
        Self {
            unknown_held: held,
            held_by_source: SourceLevels::default(),
            source_of: HashMap::new(),
        }
    }

    /// What one key may hold at `level` now: `share - min(U, share - F_L)`, never
    /// below `F_L` (and the share itself when it is below `F_L`).
    fn allowance(&self, level: Level, share: u64) -> u64 {
        allowance_at(level, share, SHARE_FLOOR, self.unknown_held)
    }

    /// Whether `source` may take one more mailbox under `caps`: every level it has is below its
    /// allowance. Changes nothing.
    #[must_use]
    pub(crate) fn has_room(&self, source: Option<SourceKeys>, caps: &LevelCaps) -> bool {
        self.held_by_source
            .check(source, |level, held| {
                if held < self.allowance(level, caps.of(level)) {
                    return Ok(());
                }
                Err(level)
            })
            .is_ok()
    }

    /// `source` took the mailbox `mailbox_id`, at every level it has; called only after the
    /// commit of its registration returned `Ok`.
    pub fn charge(&mut self, source: Option<SourceKeys>, mailbox_id: MailboxId) {
        if self.source_of.insert(mailbox_id, source).is_none() {
            self.held_by_source.charge(source, |_, held| *held += 1);
        }
    }

    /// The mailbox `mailbox_id` was removed: its place returns to the key that
    /// took it, at every level, or to everyone when this process did not admit it.
    pub fn release(&mut self, mailbox_id: &MailboxId) {
        let Some(source) = self.source_of.remove(mailbox_id) else {
            self.unknown_held = self.unknown_held.saturating_sub(1);
            return;
        };
        self.held_by_source
            .release(source, |_, held| *held = held.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests;
