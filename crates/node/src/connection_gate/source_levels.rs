// SPDX-License-Identifier: AGPL-3.0-only
//! The one level rule of every limiter that counts by source prefix: a native IPv6 source
//! counts at three levels (its base prefix, its `/48` and its `/32`); an IPv4 or folded
//! source counts at one (ADR 0021 section 2.0, "Source prefix grouping" and "IPv6 levels").
//!
//! [`SourceLevels`] holds one map per level and is the only place that decides how a
//! request is counted: every level the source has a key for is checked before any level is
//! charged, a refusal charges nothing, a release gives back at every level it charged, and a
//! map holds no zero entry, so no table is larger than the number of live holds. The maps
//! keep the default `SipHash` of `HashMap`: the keys are chosen by the remote party. A
//! caller with no IP address counts at the base level only, under one shared key, never
//! "no limit". The state is memory only, and no prefix reaches a log: [`SourceLevels`] prints
//! the size of its tables and nothing else.
//!
//! [`LevelCaps`] holds the caps of one limiter and derives them from the base cap (ADR 0021
//! section 2.0, "IPv6 levels"): the `/48` cap is the base cap, the `/32` cap is four times
//! it, at most half of the limiter's total, and never below the `/48` cap, so the caps are
//! always in the order `base <= /48 <= /32 <= total`.

use std::collections::HashMap;

use super::source_prefix::{SourceKeys, SourcePrefix};

/// The level of a source prefix a count is kept at, from the finest to the coarsest key. The
/// base level is cut at the configured length (`--ipv6-prefix-bits` or
/// `--ipv4-prefix-bits`); `Site` and `Allocation` exist for native IPv6 sources only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    /// The configured base prefix.
    Base,
    /// The IPv6 `/48` of one end site.
    Site,
    /// The IPv6 `/32` of one provider allocation.
    Allocation,
}

impl Level {
    /// Every level, in the order every check runs.
    pub(crate) const ALL: [Self; 3] = [Self::Base, Self::Site, Self::Allocation];

    /// The place of the level in [`LEVELS`] and in every per-level array.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Base => 0,
            Self::Site => 1,
            Self::Allocation => 2,
        }
    }
}

/// The levels in the order every check runs.
const LEVELS: [Level; 3] = Level::ALL;

/// What a level table holds for one key: a count of holds, or of bytes. An entry that is
/// [`Held::is_empty`] is removed, so a table has no zero entry.
pub(crate) trait Held: Copy + Default {
    /// Whether nothing is held any more.
    fn is_empty(&self) -> bool;
}

impl Held for u64 {
    fn is_empty(&self) -> bool {
        *self == 0
    }
}

/// A table of optional entries, such as buckets: no entry is the same as a full bucket, and a
/// key with an empty cell is removed by [`SourceLevels::release`].
impl<T: Copy> Held for Option<T> {
    fn is_empty(&self) -> bool {
        self.is_none()
    }
}

/// The key of one source in one level table: a prefix, or the one shared key of a caller that
/// has no IP address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    Unknown,
    Prefix(SourcePrefix),
}

/// The slot of `source` at each level, in the order of [`LEVELS`]; a level with no key is
/// `None`. The one list that every check, charge and release goes through, so a level is
/// never charged without being checked.
fn slots(source: Option<SourceKeys>) -> [Option<Slot>; 3] {
    match source {
        None => [Some(Slot::Unknown), None, None],
        Some(keys) => Level::ALL.map(|level| prefix_at(keys, level).map(Slot::Prefix)),
    }
}

/// The prefix of `source` at `level`: the base prefix at the base level, and the `/48` and the
/// `/32` of a native IPv6 source; `None` for a level the source has no key at. The one mapping
/// of a source to its keys.
pub(crate) const fn prefix_at(source: SourceKeys, level: Level) -> Option<SourcePrefix> {
    match level {
        Level::Base => Some(source.base),
        Level::Site => source.site,
        Level::Allocation => source.allocation,
    }
}

/// Whether `source` has a key at `level`: a limiter that keeps its own state per level touches
/// only the levels this says yes to (a connection with no IP has the shared key at the base
/// level alone).
pub(crate) fn has_key(source: Option<SourceKeys>, level: Level) -> bool {
    slots(source)[level.index()].is_some()
}

/// The counts of one limiter, one table per level.
#[derive(Default)]
pub(crate) struct SourceLevels<H: Held> {
    tables: [HashMap<Slot, H>; 3],
}

impl<H: Held> SourceLevels<H> {
    /// What `verdict` says about `source` at every level it has a key for, in order: the
    /// first refusal is returned. `verdict` gets the level and what that level holds for the
    /// key (the default when nothing). Nothing is charged.
    pub(crate) fn check<E>(
        &self,
        source: Option<SourceKeys>,
        mut verdict: impl FnMut(Level, H) -> Result<(), E>,
    ) -> Result<(), E> {
        for ((level, slot), table) in LEVELS.into_iter().zip(slots(source)).zip(&self.tables) {
            if let Some(slot) = slot {
                verdict(level, table.get(&slot).copied().unwrap_or_default())?;
            }
        }
        Ok(())
    }

    /// Applies `add` to what `source` holds at every level it has a key for; `add` gets the
    /// level, because the shape of a bucket may differ per level.
    pub(crate) fn charge(
        &mut self,
        source: Option<SourceKeys>,
        mut add: impl FnMut(Level, &mut H),
    ) {
        for ((level, slot), table) in LEVELS.into_iter().zip(slots(source)).zip(&mut self.tables) {
            if let Some(slot) = slot {
                add(level, table.entry(slot).or_default());
            }
        }
    }

    /// [`Self::check`], then [`Self::charge`] when every level passed: a refused request
    /// charges no level.
    pub(crate) fn try_charge<E>(
        &mut self,
        source: Option<SourceKeys>,
        verdict: impl FnMut(Level, H) -> Result<(), E>,
        add: impl FnMut(Level, &mut H),
    ) -> Result<(), E> {
        self.check(source, verdict)?;
        self.charge(source, add);
        Ok(())
    }

    /// Applies `subtract` to what `source` holds at every level it has a key for, and drops
    /// an entry that is empty afterwards. A key with no entry is left alone.
    pub(crate) fn release(
        &mut self,
        source: Option<SourceKeys>,
        mut subtract: impl FnMut(Level, &mut H),
    ) {
        for ((level, slot), table) in LEVELS.into_iter().zip(slots(source)).zip(&mut self.tables) {
            let Some(slot) = slot else { continue };
            if let Some(held) = table.get_mut(&slot) {
                subtract(level, held);
                if held.is_empty() {
                    table.remove(&slot);
                }
            }
        }
    }

    /// What `source` holds at `level`: the default for a level it has no key at and for a key
    /// with no entry.
    pub(crate) fn get_at(&self, source: Option<SourceKeys>, level: Level) -> H {
        let Some(slot) = slots(source)[level.index()] else {
            return H::default();
        };
        self.tables[level.index()]
            .get(&slot)
            .copied()
            .unwrap_or_default()
    }

    /// Sets what `source` holds at `level` alone; an empty value removes the entry. A source with
    /// no key at the level changes nothing.
    pub(crate) fn put_at(&mut self, source: Option<SourceKeys>, level: Level, held: H) {
        let Some(slot) = slots(source)[level.index()] else {
            return;
        };
        let table = &mut self.tables[level.index()];
        if held.is_empty() {
            table.remove(&slot);
        } else {
            table.insert(slot, held);
        }
    }

    /// Removes the entry of `source` at `level` alone and returns it; the other levels of the
    /// source keep theirs.
    pub(crate) fn remove_at(&mut self, source: Option<SourceKeys>, level: Level) -> Option<H> {
        let slot = slots(source)[level.index()]?;
        self.tables[level.index()].remove(&slot)
    }

    /// Keeps the entries `keep` says yes to, at every level: the sweep of entries that carry
    /// no information any more (a bucket that is full again). `keep` gets the level and what
    /// the entry holds; it never sees a prefix.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Level, &H) -> bool) {
        for (level, table) in LEVELS.into_iter().zip(&mut self.tables) {
            table.retain(|_, held| keep(level, held));
        }
    }

    /// Whether no level holds an entry.
    pub(crate) fn is_empty(&self) -> bool {
        self.tables.iter().all(HashMap::is_empty)
    }

    /// How many entries each level holds, in the order base, `/48`, `/32`.
    pub(crate) fn entries(&self) -> [usize; 3] {
        self.tables.each_ref().map(HashMap::len)
    }
}

impl SourceLevels<u64> {
    /// Adds `amount` for `source` at every level, unless some level would then hold more than
    /// its cap in `caps`; the first level over its cap is the refusal and nothing is charged.
    pub(crate) fn try_add(
        &mut self,
        source: Option<SourceKeys>,
        caps: &LevelCaps,
        amount: u64,
    ) -> Result<(), Level> {
        self.try_charge(
            source,
            |level, held| match held.checked_add(amount) {
                Some(total) if total <= caps.of(level) => Ok(()),
                _ => Err(level),
            },
            |_, held| *held += amount,
        )
    }

    /// Gives `amount` back for `source` at every level it was charged.
    pub(crate) fn subtract(&mut self, source: Option<SourceKeys>, amount: u64) {
        self.release(source, |_, held| *held = held.saturating_sub(amount));
    }

    /// What `source` holds at `level`; zero for a level it has no key at.
    pub(crate) fn held_at(&self, source: Option<SourceKeys>, level: Level) -> u64 {
        self.get_at(source, level)
    }
}

/// Whether `source` may have one more place beside those that the sources `held` have.
pub(crate) fn source_fits(
    held: impl Iterator<Item = Option<SourceKeys>>,
    source: Option<SourceKeys>,
    caps: &LevelCaps,
) -> bool {
    let mut counts = SourceLevels::default();
    for one in held {
        counts.charge(one, |_, count: &mut u64| *count += 1);
    }
    counts.try_add(source, caps, 1).is_ok()
}

/// Counts only: a derived `Debug` would print every prefix with a hold, and a prefix is kept
/// out of logs (ADR 0014 section 2.7).
impl<H: Held> std::fmt::Debug for SourceLevels<H> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [base, site, allocation] = self.entries();
        formatter
            .debug_struct("SourceLevels")
            .field("base_entries", &base)
            .field("site_entries", &site)
            .field("allocation_entries", &allocation)
            .finish()
    }
}

/// How many times the `/48` cap the `/32` cap may be (ADR 0021 section 2.0, "IPv6 levels").
const ALLOCATION_FACTOR: u64 = 4;

/// The caps of one limiter at each level, always in the order `base <= /48 <= /32 <= total`,
/// whatever `--ipv6-prefix-bits` is (a base coarser than a `/48` only makes the base level
/// the stricter one). The only constructor is [`LevelCaps::from_share`], so no other order exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LevelCaps {
    base: u64,
    site: u64,
    allocation: u64,
}

impl LevelCaps {
    /// The caps derived from the base cap `base` (ADR 0021 section 2.0, "IPv6 levels"): the
    /// `/48` cap is `base`, the `/32` cap is `min(4 x base, floor(total / 2))` (`4 x base`
    /// when the limiter has no total) and never below the `/48` cap. A `base` above `total`
    /// is cut to it: the total refuses first, so no count above it exists.
    pub(crate) fn from_share(base: u64, total: Option<u64>) -> Self {
        let base = total.map_or(base, |total| base.min(total));
        let ceiling = base.saturating_mul(ALLOCATION_FACTOR);
        let allocation = total
            .map_or(ceiling, |total| ceiling.min(total / 2))
            .max(base);
        Self {
            base,
            site: base,
            allocation,
        }
    }

    /// The caps of a limiter with no total whose base setting has the range up to `ceiling`:
    /// [`Self::from_share`] with a total of twice the ceiling, so the `/32` cap is
    /// `min(4 x base, ceiling)` and never below the `/48` cap. A bucket's burst or rate has no
    /// total of its own; its range is the only bound it has.
    pub(crate) fn within_range(base: u64, ceiling: u64) -> Self {
        Self::from_share(base, Some(ceiling.saturating_mul(2)))
    }

    /// The value at `level` of a `u32` setting `base` whose range ends at `ceiling`
    /// ([`Self::within_range`]); it fits the setting, so never above `ceiling`.
    pub(crate) fn within_range_at(base: u32, ceiling: u32, level: Level) -> u32 {
        let value = Self::within_range(u64::from(base), u64::from(ceiling)).of(level);
        u32::try_from(value).unwrap_or(ceiling)
    }

    /// The cap at `level`.
    pub(crate) const fn of(&self, level: Level) -> u64 {
        match level {
            Level::Base => self.base,
            Level::Site => self.site,
            Level::Allocation => self.allocation,
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
