// SPDX-License-Identifier: AGPL-3.0-only
//! The renewal of a published username (spec 3.6.5, "Expiry"): an entry is valid for 90 days
//! from its signed `published_at`, so a device republishes the name before that. No store and
//! no clock here: the sdk reads the time and the own record and calls these verdicts.
//!
//! A renewal is one entry for the same name under every key the state holds, signed as the
//! next version, so it replaces every held entry at once. It is due when the oldest entry a
//! node holds is at least `renew_after_days` old; the time of that entry is
//! `entries_from`, which [`HandleStep::entries_from_after`] keeps up to date and which is
//! never later than the true oldest (a renewal that came early is harmless, one that came
//! late lets a name expire). A time that is not known counts as 0: due at once.

use super::{HandleStep, IndexKeys, PublicationState, Published};
use pigeon_proto::handle_entry::HandleKind;

/// Seconds in a day, the unit of `renew_after_days`.
pub const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// The time from which an entry that is `entries_from` old is to be renewed.
const fn renewal_time(entries_from: u64, renew_after_days: u64) -> u64 {
    entries_from.saturating_add(renew_after_days.saturating_mul(SECONDS_PER_DAY))
}

/// Whether a renewal is due `now` for entries held since `entries_from`.
#[must_use]
pub const fn renew_due(entries_from: u64, now: u64, renew_after_days: u64) -> bool {
    now >= renewal_time(entries_from, renew_after_days)
}

/// The Unix time from which the entries of `current` are to be renewed, or `None` when it
/// holds none (no name, or state 1). `entries_from` is the oldest `published_at` among them,
/// `None` when it is not known.
#[must_use]
pub fn next_renewal(
    current: Option<&Published>,
    entries_from: Option<u64>,
    renew_after_days: u64,
) -> Option<u64> {
    current
        .filter(|published| !published.state.keys().is_empty())
        .map(|_| renewal_time(entries_from.unwrap_or(0), renew_after_days))
}

/// The step that renews the entries of `current` when they are due `now`, or `None` when
/// nothing is held or the oldest entry is younger than `renew_after_days`.
#[must_use]
pub fn plan_renewal(
    current: Option<&Published>,
    entries_from: Option<u64>,
    now: u64,
    renew_after_days: u64,
) -> Option<HandleStep> {
    let published = current.filter(|published| !published.state.keys().is_empty())?;
    if !renew_due(entries_from.unwrap_or(0), now, renew_after_days) {
        return None;
    }
    Some(HandleStep {
        kind: HandleKind::Entry,
        name: published.name.clone(),
        keys: published.state.keys(),
    })
}

/// The oldest entry time that is still true when `state` holds keys: `entries_from` as it
/// is, 0 when it is not known, and `None` when no key is held.
#[must_use]
pub fn held_entries_from(state: PublicationState, entries_from: Option<u64>) -> Option<u64> {
    if state.keys().is_empty() {
        None
    } else {
        Some(entries_from.unwrap_or(0))
    }
}

impl HandleStep {
    /// Whether this step renews: an entry for the name `before` holds, under every key it
    /// holds. The entries [`plan`](super::plan) writes add keys the name does not hold, so
    /// they are never a renewal.
    #[must_use]
    pub fn renews(&self, before: Option<&Published>) -> bool {
        let Some(held) = before
            .filter(|published| published.name == self.name)
            .map(|published| published.state.keys())
        else {
            return false;
        };
        self.kind == HandleKind::Entry && !held.is_empty() && held.without(self.keys).is_empty()
    }

    /// The oldest `published_at` among the entries a node holds after this step is taken, for
    /// a step signed at `signed_at` after `before` (the last name and state) with
    /// `entries_from` before it. A renewal, and an entry for a name that holds nothing, start
    /// it at `signed_at`; an entry that adds a key keeps the older time; a withdrawal keeps
    /// it for what is left, which may be older than the true oldest (a renewal then comes
    /// early, never late); nothing left is `None`.
    #[must_use]
    pub fn entries_from_after(
        &self,
        before: Option<&Published>,
        entries_from: Option<u64>,
        signed_at: u64,
    ) -> Option<u64> {
        let held_before = before
            .filter(|published| published.name == self.name)
            .map_or(IndexKeys::NONE, |published| published.state.keys());
        let oldest = match self.kind {
            HandleKind::Entry if held_before.is_empty() || self.renews(before) => Some(signed_at),
            HandleKind::Entry => Some(entries_from.unwrap_or(0).min(signed_at)),
            HandleKind::Withdrawal => entries_from,
        };
        held_entries_from(self.after(before).state, oldest)
    }
}

#[cfg(test)]
mod tests;
