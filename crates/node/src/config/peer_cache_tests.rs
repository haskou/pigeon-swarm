// SPDX-License-Identifier: AGPL-3.0-only
//! The cap of the peer cache, `--peer-cache-entries`: 256 to 4 096, default
//! 256. Zero, one below and one above each bound are refused at start
//! (`Config::validate`) with a text that names the flag and both ends.

use super::test_support::parse;
use crate::peer_cache::PeerCacheCap;

fn refusal(entries: &str) -> Result<(), String> {
    parse(&["--peer-cache-entries", entries]).validate()
}

#[test]
fn the_default_cap_is_256_entries() {
    let config = parse(&[]);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.peer_cache_cap().map(PeerCacheCap::entries), Ok(256));
}

#[test]
fn the_cap_is_taken_at_both_bounds() {
    for entries in [256_u32, 4_096] {
        let config = parse(&["--peer-cache-entries", &entries.to_string()]);
        assert_eq!(config.validate(), Ok(()), "{entries}");
        assert_eq!(
            config.peer_cache_cap().map(PeerCacheCap::entries),
            Ok(entries)
        );
    }
}

#[test]
fn the_cap_is_refused_at_zero_one_below_the_least_and_one_above_the_greatest() {
    for entries in ["0", "255", "4097"] {
        assert_eq!(
            refusal(entries),
            Err(String::from("--peer-cache-entries must be 256 to 4096")),
            "{entries}"
        );
        assert!(
            parse(&["--peer-cache-entries", entries])
                .peer_cache_cap()
                .is_err(),
            "{entries}"
        );
    }
}
