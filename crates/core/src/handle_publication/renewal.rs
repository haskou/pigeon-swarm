// SPDX-License-Identifier: AGPL-3.0-only
//! The renewal of a published username (spec 3.6.5, "Expiry"): an entry is valid for 90 days
//! from its signed `published_at`, so a device republishes the name before that. No store and
//! no clock here: the sdk reads the time and the own record and calls these verdicts.
//!
//! A renewal is an entry for the same name, one signed record for each key that is in the choice
//! and that a node may hold ([`HeldName::wanted`]), never a key the person withdrew, and there is
//! none without the full-handle key among them. It takes the next version, so it replaces those
//! entries. It is due when the oldest of them is at least `renew_after_days` old; its time is
//! `entries_from`, which [`HandleStep::entries_from_after`] keeps up to date and which is never
//! later than the true oldest (a renewal that came early is harmless, one that came late lets a
//! name expire). A time that is not known counts as 0: due at once.

use super::{HandleStep, HeldName, IndexKeys};
use pigeon_proto::handle_entry::{HandleKind, SECONDS_PER_DAY};

/// The time from which an entry that is `entries_from` old is to be renewed.
const fn renewal_time(entries_from: u64, renew_after_days: u64) -> u64 {
    entries_from.saturating_add(renew_after_days.saturating_mul(SECONDS_PER_DAY))
}

/// Whether a renewal is due `now` for entries held since `entries_from`.
#[must_use]
pub const fn renew_due(entries_from: u64, now: u64, renew_after_days: u64) -> bool {
    now >= renewal_time(entries_from, renew_after_days)
}

/// The keys a renewal of `held` takes, or `None` when it is not renewed.
fn renewed_keys(held: &HeldName) -> Option<IndexKeys> {
    Some(held.wanted()).filter(|keys| keys.full_handle)
}

/// The Unix time from which the entries of `current` are to be renewed, or `None` when no
/// renewal takes them. `entries_from` is the oldest `published_at` among them, `None` when it is
/// not known.
#[must_use]
pub fn next_renewal(
    current: Option<&HeldName>,
    entries_from: Option<u64>,
    renew_after_days: u64,
) -> Option<u64> {
    current
        .and_then(renewed_keys)
        .map(|_| renewal_time(entries_from.unwrap_or(0), renew_after_days))
}

/// The step that renews the entries of `current` when they are due `now`, or `None` when no
/// renewal takes them or the oldest entry is younger than `renew_after_days`.
#[must_use]
pub fn plan_renewal(
    current: Option<&HeldName>,
    entries_from: Option<u64>,
    now: u64,
    renew_after_days: u64,
) -> Option<HandleStep> {
    let held = current?;
    let keys = renewed_keys(held)?;
    if !renew_due(entries_from.unwrap_or(0), now, renew_after_days) {
        return None;
    }
    Some(HandleStep {
        kind: HandleKind::Entry,
        name: held.name().clone(),
        keys,
    })
}

/// The oldest entry time that is still true for the wanted entries of `held`: `entries_from`
/// as it is, 0 when it is not known, and `None` when the person wants none of them.
#[must_use]
pub fn held_entries_from(held: &HeldName, entries_from: Option<u64>) -> Option<u64> {
    if held.wanted().is_empty() {
        None
    } else {
        Some(entries_from.unwrap_or(0))
    }
}

impl HandleStep {
    /// Whether this step renews: an entry for the name `before` holds, under every key that is
    /// wanted there, or, when none is, under every key a node may hold (the name is published
    /// again over a withdrawal that is not settled). An older entry is then under each of those
    /// keys. An entry that only adds a key is no renewal.
    #[must_use]
    pub fn renews(&self, before: Option<&HeldName>) -> bool {
        let Some(held) = before.filter(|held| *held.name() == self.name) else {
            return false;
        };
        let older = if held.wanted().is_empty() {
            held.held()
        } else {
            held.wanted()
        };
        self.kind == HandleKind::Entry && !older.is_empty() && older.without(self.keys).is_empty()
    }

    /// The oldest `published_at` among the wanted entries a node holds after this step is taken,
    /// for a step signed at `signed_at` after `before` with `entries_from` before it. A
    /// renewal, and an entry for a name with no wanted entry, start it at `signed_at`; an entry
    /// that adds a key keeps the older time; a withdrawal keeps it for what is left, which may
    /// be older than the true oldest (a renewal then comes early, never late); nothing left is
    /// `None`.
    #[must_use]
    pub fn entries_from_after(
        &self,
        before: Option<&HeldName>,
        entries_from: Option<u64>,
        signed_at: u64,
    ) -> Option<u64> {
        let wanted_before = before
            .filter(|held| *held.name() == self.name)
            .map_or(IndexKeys::NONE, HeldName::wanted);
        let oldest = match self.kind {
            HandleKind::Entry if wanted_before.is_empty() || self.renews(before) => Some(signed_at),
            HandleKind::Entry => Some(entries_from.unwrap_or(0).min(signed_at)),
            HandleKind::Withdrawal => entries_from,
        };
        held_entries_from(&self.after(before), oldest)
    }
}

#[cfg(test)]
mod tests;
