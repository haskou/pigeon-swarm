// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the options of the data plane.

use clap::CommandFactory as _;
use pigeon_net::blocks::COPY_BYTES;
use pigeon_proto::object_manifest::MAX_PROOF_BYTES;

use super::*;
use crate::config::test_support::parse;

const CAP: &str = "--data-plane-store-cap";
const BLOCK_KIB: &str = "--data-plane-block-kib";
const SERVE_GIB: &str = "--data-plane-serve-gib-per-day";

/// Why the start refuses `value` for `flag`, if it does.
fn refusal(flag: &str, value: &str) -> Option<String> {
    parse(&[flag, value]).validate().err()
}

#[test]
fn store_cap_and_block_size_are_refused_past_each_bound() {
    for cap in [
        "0",
        "1048575",
        "1152921504606846977",
        "18446744073709551615",
    ] {
        assert_eq!(
            refusal(CAP, cap).as_deref(),
            Some("--data-plane-store-cap must be 1048576 to 1152921504606846976 bytes"),
            "{cap}"
        );
        assert_eq!(StoreCap::new(cap.parse().unwrap()), None, "{cap}");
    }
    for kib in [
        "0",
        "1",
        "32",
        "63",
        "65",
        "96",
        "192",
        "1023",
        "1025",
        "2048",
        "4294967295",
    ] {
        assert_eq!(
            refusal(BLOCK_KIB, kib).as_deref(),
            Some("--data-plane-block-kib must be 64, 128, 256, 512 or 1024"),
            "{kib}"
        );
    }
}

#[test]
fn each_bound_and_each_block_size_reaches_the_limits() {
    for cap in [1_048_576, 1_048_577, 1_152_921_504_606_846_976] {
        let limits = parse(&[CAP, &cap.to_string()]).data_plane().unwrap();
        assert_eq!(limits.store_cap.map(StoreCap::bytes), Some(cap));
        assert_eq!(limits.block_size.bytes(), 262_144);
    }
    for kib in [64, 128, 256, 512, 1_024] {
        let config = parse(&[BLOCK_KIB, &kib.to_string()]);
        config.validate().unwrap();
        let limits = config.data_plane().unwrap();
        assert_eq!(limits.block_size.bytes(), kib * 1_024, "{kib}");
        assert_eq!(limits.store_cap, None);
    }
}

#[test]
fn serve_limits_are_refused_past_each_bound() {
    let mut taken = Vec::new();
    for gib in ["0", "131073", "4294967295"] {
        let refused = refusal(SERVE_GIB, gib);
        if refused.as_deref() != Some("--data-plane-serve-gib-per-day must be 1 to 131072") {
            taken.push(format!("{gib} GiB: {refused:?}"));
        }
    }
    let usual = ServeSettings::default();
    for (answers_per_peer, reads_at_once, error) in [
        (0, 16, ServeLimitsError::Answers),
        (65, 16, ServeLimitsError::Answers),
        (8, 0, ServeLimitsError::Reads),
        (8, 65, ServeLimitsError::Reads),
    ] {
        let settings = ServeSettings {
            answers_per_peer,
            reads_at_once,
            ..usual
        };
        if ServeLimits::new(settings) != Err(error) {
            taken.push(format!("{settings:?}"));
        }
    }
    assert_eq!(taken, [""; 0], "taken");

    let limits = |arguments: &[&str]| *parse(arguments).serve_limits().unwrap().settings();
    let defaults = limits(&[]);
    assert_eq!(defaults, usual);
    let values = (
        defaults.gib_per_day,
        defaults.answers_per_peer,
        defaults.reads_at_once,
    );
    assert_eq!(values, (64, 8, 16));
    for gib_per_day in [1, 131_072] {
        let set = limits(&[SERVE_GIB, &gib_per_day.to_string()]);
        assert_eq!(set.gib_per_day, gib_per_day);
    }
    for bound in [1, 64] {
        let settings = ServeSettings {
            answers_per_peer: bound,
            reads_at_once: bound,
            ..usual
        };
        assert!(ServeLimits::new(settings).is_ok(), "{bound}");
    }
}

/// A stream holds one piece of a block and one proof, and the guide states the sum.
#[test]
fn the_worst_case_is_the_sum_of_the_guide() {
    let of_a_stream = COPY_BYTES + MAX_PROOF_BYTES;
    let streams = |config: &Config| {
        let public = config.public_incoming_connections();
        let mut incoming = vec![public];
        for network in config.private_networks().unwrap() {
            let gate = config.private_gate_config(&network).unwrap();
            incoming.push(gate.limits.max_established_incoming);
        }
        let of_an_instance = |incoming| config.bulk_limits(incoming).unwrap().in_all();
        incoming.into_iter().map(of_an_instance).sum::<usize>()
    };
    assert_eq!(streams(&parse(&[])) * of_a_stream, 34_340_864);
    let one_more = streams(&parse(&["--private-network", "0a"])) - streams(&parse(&[]));
    assert_eq!(one_more * of_a_stream, 2_682_880);

    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/guide/node.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    // 34 340 864 and 2 682 880 bytes.
    for sum in ["32.75 MiB", "2.56 MiB"] {
        assert!(guide.contains(sum), "the guide does not name {sum}");
    }
}

#[test]
fn the_data_plane_has_three_options_and_stores_nothing_by_default() {
    let options: Vec<[String; 3]> = Config::command()
        .get_arguments()
        .filter(|option| {
            option
                .get_long()
                .is_some_and(|name| name.starts_with("data-plane-"))
        })
        .map(|option| {
            let text = |value: Option<&std::ffi::OsStr>| {
                value.unwrap_or_default().to_string_lossy().into_owned()
            };
            [
                option.get_long().unwrap().to_owned(),
                text(option.get_env()),
                text(option.get_default_values().first().map(AsRef::as_ref)),
            ]
        })
        .collect();
    assert_eq!(
        options,
        [
            ["data-plane-store-cap", "PIGEON_DATA_PLANE_STORE_CAP", ""],
            ["data-plane-block-kib", "PIGEON_DATA_PLANE_BLOCK_KIB", "256"],
            [
                "data-plane-serve-gib-per-day",
                "PIGEON_DATA_PLANE_SERVE_GIB_PER_DAY",
                "64",
            ],
        ]
        .map(|option| option.map(str::to_owned))
    );
}
