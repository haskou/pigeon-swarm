// SPDX-License-Identifier: AGPL-3.0-only
//! The entry cap of the peer cache, the one validated setting of the file
//! (`--peer-cache-entries`, networks design section 4.3.1 item 1).

use std::ops::RangeInclusive;

use crate::flag_range::{OutOfRange, in_range};

/// The flag that sets the cap.
pub const FLAG: &str = "--peer-cache-entries";

/// The default cap.
pub const DEFAULT_ENTRIES: u32 = 256;

/// The least accepted cap.
pub const MIN_ENTRIES: u32 = 256;

/// The greatest accepted cap.
pub const MAX_ENTRIES: u32 = 4_096;

/// The number of groups the cap is divided over: one group may hold a 32nd of
/// the cap, so that 32 source networks are needed to fill a cache.
const GROUP_DIVISOR: u32 = 32;

const BOUNDS: RangeInclusive<u32> = MIN_ENTRIES..=MAX_ENTRIES;

/// The cap is outside [`MIN_ENTRIES`] to [`MAX_ENTRIES`]. The text names the
/// flag and both ends of its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{flag} must be {min} to {max}")]
pub struct PeerCacheCapError {
    /// The flag that is out of range.
    pub flag: &'static str,
    /// The least valid value.
    pub min: u32,
    /// The greatest valid value.
    pub max: u32,
}

impl From<OutOfRange> for PeerCacheCapError {
    fn from(refused: OutOfRange) -> Self {
        Self {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The most entries the cache holds, from [`MIN_ENTRIES`] to [`MAX_ENTRIES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCacheCap(u32);

impl PeerCacheCap {
    /// The cap of `entries` entries.
    ///
    /// # Errors
    /// [`PeerCacheCapError`] when `entries` is outside the accepted range.
    pub fn new(entries: u32) -> Result<Self, PeerCacheCapError> {
        Ok(Self(in_range(FLAG, entries, &BOUNDS)?))
    }

    /// The most entries the cache holds.
    #[must_use]
    pub const fn entries(self) -> u32 {
        self.0
    }

    /// [`Self::entries`] as a length.
    #[must_use]
    pub(super) fn entry_limit(self) -> usize {
        usize::try_from(self.entries()).unwrap_or(usize::MAX)
    }

    /// [`Self::per_group`] as a length.
    #[must_use]
    pub(super) fn group_limit(self) -> usize {
        usize::try_from(self.per_group()).unwrap_or(usize::MAX)
    }

    /// The most entries one group of source networks holds: a 32nd of the cap,
    /// rounded down.
    #[must_use]
    pub const fn per_group(self) -> u32 {
        self.0 / GROUP_DIVISOR
    }
}

impl Default for PeerCacheCap {
    fn default() -> Self {
        Self(DEFAULT_ENTRIES)
    }
}
