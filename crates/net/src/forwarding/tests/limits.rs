// SPDX-License-Identifier: AGPL-3.0-only
//! The values of ADR 0040 section 3: each default, each bound at its value and
//! one beside it, and what is computed from them.

use std::time::Duration;

use super::{
    super::{
        DAY_ENTRIES, ForwardingLimits, ForwardingLimitsError, ForwardingSettings, JoinLimits,
        PATH_BUFFER_BYTES, PathNetwork,
    },
    HANDSHAKE, STREAMS, checked, limits,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

const PUBLIC: ForwardingSettings = ForwardingSettings {
    network: PathNetwork::Public,
    max_paths: 16,
    paths_per_target: 4,
    paths_per_source_and_target: 1,
    mib_per_path: 64,
    path_secs: 600,
    idle_secs: 30,
    gib_per_day: 10,
    request_burst: 8,
    requests_per_minute: 6,
    paths_per_requester: 2,
    paths_per_link: 4,
    links: 3,
    delivery_burst: 64,
    deliveries_per_minute: 60,
    unreachable_secs: 600,
};

#[test]
fn the_defaults_are_those_of_the_table() {
    let of = |network| ForwardingSettings::of(network, STREAMS);
    assert_eq!(of(PathNetwork::Public), PUBLIC);
    let private = ForwardingSettings {
        network: PathNetwork::Private,
        max_paths: 4,
        links: 8,
        ..PUBLIC
    };
    assert_eq!(of(PathNetwork::Private), private);
    assert_eq!((PATH_BUFFER_BYTES, DAY_ENTRIES), (65_536, 4096));
}

#[test]
fn a_connection_with_fewer_streams_lowers_the_defaults_of_a_connection() {
    for streams in 1..=6 {
        let settings = ForwardingSettings::of(PathNetwork::Public, streams);
        let expected = streams.min(4);
        assert_eq!(
            (settings.paths_per_target, settings.paths_per_link),
            (expected, expected),
            "{streams} streams"
        );
        assert!(ForwardingLimits::new(settings, HANDSHAKE, streams).is_ok());
    }
}

type Field = fn(&mut ForwardingSettings) -> &mut u32;

/// Each value with its name and its range.
const RANGES: [(&str, Field, u32, u32); 15] = [
    ("--max-forwarded-paths", |s| &mut s.max_paths, 1, 128),
    ("paths_per_target", |s| &mut s.paths_per_target, 1, 32),
    (
        "paths_per_source_and_target",
        |s| &mut s.paths_per_source_and_target,
        1,
        8,
    ),
    ("mib_per_path", |s| &mut s.mib_per_path, 8, 1024),
    ("path_secs", |s| &mut s.path_secs, 60, 3600),
    ("idle_secs", |s| &mut s.idle_secs, 10, 120),
    ("--forwarded-gib-per-day", |s| &mut s.gib_per_day, 1, 1024),
    ("request_burst", |s| &mut s.request_burst, 1, 64),
    ("requests_per_minute", |s| &mut s.requests_per_minute, 1, 60),
    ("paths_per_requester", |s| &mut s.paths_per_requester, 1, 8),
    ("paths_per_link", |s| &mut s.paths_per_link, 1, 32),
    ("links", |s| &mut s.links, 1, 8),
    ("delivery_burst", |s| &mut s.delivery_burst, 8, 256),
    (
        "deliveries_per_minute",
        |s| &mut s.deliveries_per_minute,
        6,
        600,
    ),
    ("unreachable_secs", |s| &mut s.unreachable_secs, 60, 3600),
];

#[test]
fn each_value_is_taken_at_its_bounds_and_refused_beside_them() {
    // Room for each range: a day that holds the largest path, and connections
    // with as many streams as a target may have paths.
    let with = |field: Field, value| {
        let mut settings = PUBLIC;
        settings.gib_per_day = 1024;
        *field(&mut settings) = value;
        ForwardingLimits::new(settings, HANDSHAKE, 32).map(|limits| *limits.settings())
    };
    for (setting, field, min, max) in RANGES {
        for value in [min, max] {
            let taken = with(field, value).map(|mut settings| *field(&mut settings));
            assert_eq!(taken, Ok(value), "{setting}");
        }
        for value in [min - 1, max + 1] {
            let refused = Err(ForwardingLimitsError::OutOfRange { setting, min, max });
            assert_eq!(with(field, value), refused, "{setting} at {value}");
        }
    }
}

#[test]
fn no_value_asks_for_more_paths_than_a_connection_has_streams() {
    for (setting, field) in [(RANGES[1].0, RANGES[1].1), (RANGES[10].0, RANGES[10].1)] {
        let with = |value| checked(PathNetwork::Public, |settings| *field(settings) = value);
        assert!(with(4).is_ok(), "{setting}");
        let refused = ForwardingLimitsError::AboveTheStreams {
            setting,
            streams: 4,
        };
        assert_eq!(with(5), Err(refused));
    }
}

#[test]
fn one_path_never_carries_more_than_an_eighth_of_a_day() {
    let with = |mib_per_path| {
        checked(PathNetwork::Public, |settings| {
            settings.gib_per_day = 1;
            settings.mib_per_path = mib_per_path;
        })
    };
    assert!(with(128).is_ok());
    assert_eq!(with(129), Err(ForwardingLimitsError::PathAboveTheDay));
}

#[test]
fn the_waits_follow_the_handshake_timeout_of_the_node() {
    for secs in [2, 5, 10] {
        let handshake = Duration::from_secs(secs);
        let limits = ForwardingLimits::new(PUBLIC, handshake, STREAMS).expect("the defaults");
        assert_eq!(limits.handshake(), handshake);
        assert_eq!(limits.two_handshakes(), Duration::from_secs(2 * secs));
    }
}

#[test]
fn a_source_has_an_eighth_of_the_paths_and_of_the_day() {
    for (paths, share) in [(1, 1), (4, 1), (8, 1), (15, 1), (16, 2), (128, 16)] {
        let limits = limits(|settings| settings.max_paths = paths);
        assert_eq!(limits.paths_per_source(), share, "{paths}");
    }
    let limits = limits(|_| {});
    assert_eq!(limits.day_bytes(), 10 * GIB);
    assert_eq!(limits.day_bytes_per_source(), 1280 * MIB);
}

#[test]
fn a_path_has_64_mib_10_minutes_and_30_idle_seconds() {
    let expected = JoinLimits {
        bytes: 64 * MIB,
        life: Duration::from_secs(600),
        idle: Duration::from_secs(30),
    };
    assert_eq!(limits(|_| {}).of_a_path(), expected);
    let kept = limits(|settings| settings.unreachable_secs = 61);
    assert_eq!(kept.unreachable_for(), Duration::from_secs(61));
}

#[test]
fn a_target_has_the_paths_of_its_links_and_a_requester_tries_as_many_forwarders() {
    let of = |network| checked(network, |_| {}).expect("the defaults");
    let (public, private) = (of(PathNetwork::Public), of(PathNetwork::Private));
    assert_eq!(
        (public.paths_at_the_target(), private.paths_at_the_target()),
        (12, 32)
    );
    let tried = (
        public.forwarders_per_target(),
        private.forwarders_per_target(),
    );
    assert_eq!(tried, (3, 8));
}

#[test]
fn a_link_keeps_one_path_for_listed_peers_when_it_has_more_than_one() {
    let kept =
        |paths, lists| limits(|settings| settings.paths_per_link = paths).kept_for_listed(lists);
    assert_eq!([kept(4, true), kept(2, true), kept(1, true)], [1, 1, 0]);
    assert_eq!([kept(4, false), kept(1, false)], [0, 0]);
}

#[test]
fn a_refusal_names_the_option_and_the_range() {
    let out = ForwardingLimitsError::OutOfRange {
        setting: "--max-forwarded-paths",
        min: 1,
        max: 128,
    };
    let refused = checked(PathNetwork::Public, |settings| settings.max_paths = 129);
    assert_eq!(refused, Err(out));
    assert_eq!(out.to_string(), "--max-forwarded-paths must be 1 to 128");
}
