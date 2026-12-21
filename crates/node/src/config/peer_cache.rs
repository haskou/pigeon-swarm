// SPDX-License-Identifier: AGPL-3.0-only
//! The size cap of the peer cache, `--peer-cache-entries` (networks
//! design section 4.3.1 item 1), validated at start-up by
//! [`Config::validate`]. The cap runs from 256 to 4 096 entries; the stale and
//! eviction constants are fixed and have no flag.

use std::sync::LazyLock;

use clap::{Arg, ArgMatches, value_parser};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};
use crate::peer_cache::{DEFAULT_ENTRIES, PeerCacheCap, PeerCacheCapError};

/// The default of the flag as `clap` takes it: text that lives for the whole
/// program, from the one constant of the cap.
static DEFAULT_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_ENTRIES.to_string());

/// The raw flag; [`Config::peer_cache_cap`] validates it.
#[derive(Clone, Debug)]
pub struct PeerCacheArgs {
    /// Entries the peer cache holds: the peers this node proved on connections
    /// it opened, kept in a file so a restart has somewhere to dial. 256 to
    /// 4096; one group of source networks may hold a 32nd of it.
    pub peer_cache_entries: u32,
}

impl PeerCacheArgs {
    /// The arguments of this flag.
    pub(super) fn arguments() -> [Arg; 1] {
        [option(
            id::PEER_CACHE_ENTRIES,
            "peer-cache-entries",
            "PEER_CACHE_ENTRIES",
            "PIGEON_PEER_CACHE_ENTRIES",
            "Entries the peer cache holds: the peers this node proved on connections it opened, \
             kept in a file of the data directory so a restart has somewhere to dial; \
             validated at start. 256 to 4096. One group of source networks may hold a 32nd of it",
        )
        .value_parser(value_parser!(u32))
        .default_value(DEFAULT_TEXT.as_str())]
    }

    /// Reads the flag out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            peer_cache_entries: required::<u32>(matches, id::PEER_CACHE_ENTRIES)?,
        })
    }
}

impl Config {
    /// The cap of the peer cache, validated.
    ///
    /// # Errors
    /// [`PeerCacheCapError`] naming the flag when the cap is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn peer_cache_cap(&self) -> Result<PeerCacheCap, PeerCacheCapError> {
        PeerCacheCap::new(self.peer_cache.peer_cache_entries)
    }
}
