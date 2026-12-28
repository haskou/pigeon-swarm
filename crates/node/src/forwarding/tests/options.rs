// SPDX-License-Identifier: AGPL-3.0-only
//! The options of forwarding, and the two lines that it adds to the node status.

use clap::{CommandFactory as _, Parser as _};
use pigeon_net::forwarding::PathNetwork::{self, Private, Public};

use super::limits;
use crate::{config::Config, status::NodeStatus};

/// The node run with `options`; `None` when an option is unknown.
fn run_with(options: &[&str]) -> Option<Config> {
    let program = ["pigeon-node"].iter().chain(options);
    Config::try_parse_from(program).ok()
}

/// Whether a node run with `options` forwards in an instance of `network`.
fn forwards(options: &[&str], network: PathNetwork) -> Option<bool> {
    let forwarding = run_with(options)?.member_forwarding(network);
    forwarding.ok().map(|forwarding| forwarding.is_on)
}

#[test]
fn forwarding_has_three_options_and_is_off_by_default() {
    let command = Config::command();
    let options: Vec<_> = command
        .get_arguments()
        .filter(|option| {
            let name = option.get_long().unwrap_or_default();
            name.contains("forward")
        })
        .map(|option| {
            let text = |value: Option<&std::ffi::OsStr>| {
                value.unwrap_or_default().to_string_lossy().into_owned()
            };
            let default = option.get_default_values().first().map(AsRef::as_ref);
            [
                option.get_long().unwrap_or_default().to_owned(),
                text(option.get_env()),
                text(default),
            ]
        })
        .collect();
    let expected = [
        ["member-forwarding", "PIGEON_MEMBER_FORWARDING", "false"],
        ["max-forwarded-paths", "PIGEON_MAX_FORWARDED_PATHS", "16"],
        [
            "forwarded-gib-per-day",
            "PIGEON_FORWARDED_GIB_PER_DAY",
            "10",
        ],
    ];
    assert_eq!(options, expected);
}

#[test]
fn a_node_forwards_on_the_public_network_only_when_it_is_a_relay_too() {
    let on = ["--member-forwarding", "true"];
    let with_relay = ["--member-forwarding", "true", "--relay-server", "true"];
    assert_eq!(forwards(&[], Public), Some(false));
    assert_eq!(forwards(&[], Private), Some(false));
    assert_eq!(forwards(&["--relay-server", "true"], Public), Some(false));
    assert_eq!(forwards(&on, Public), Some(false));
    assert_eq!(forwards(&on, Private), Some(true));
    assert_eq!(forwards(&with_relay, Public), Some(true));
}

/// A private network keeps its own default of 4 paths, and a lower option lowers it.
#[test]
fn the_options_reach_the_limits_of_each_kind_of_network() {
    for (paths, public, private) in [("16", 16, 4), ("9", 9, 4), ("2", 2, 2)] {
        let options = [
            "--max-forwarded-paths",
            paths,
            "--forwarded-gib-per-day",
            "7",
        ];
        for (network, max_paths) in [(Public, public), (Private, private)] {
            let expected = limits(network, |settings| {
                settings.max_paths = max_paths;
                settings.gib_per_day = 7;
            });
            let config = run_with(&options);
            let forwarding = config.and_then(|config| config.member_forwarding(network).ok());
            let found = forwarding.map(|forwarding| forwarding.limits);
            assert_eq!(found, Some(expected), "{paths} paths");
        }
    }
}

#[test]
fn a_value_outside_its_range_stops_the_start_with_forwarding_off_too() {
    for (option, bad) in [
        ("--max-forwarded-paths", ["0", "129"]),
        ("--forwarded-gib-per-day", ["0", "1025"]),
    ] {
        for value in bad {
            let config = run_with(&[option, value]);
            let refusal = config.and_then(|config| config.validate().err());
            let refusal = refusal.unwrap_or_default();
            assert!(refusal.contains(option), "{option} {value}: {refusal:?}");
        }
    }
}

#[test]
fn the_status_has_the_bytes_forwarded_and_the_requests_refused() {
    let text = "pigeon-node-status v1\nupdated_unix_secs=5\nlisten_addresses=2\n\
                store_writable=true\nadmission=closed\nregistered_mailboxes=0\n\
                max_mailboxes=0\nauthenticated_peers=1\nrelay_bytes=7\n\
                forwarded_bytes=18446744073709551615\nforwarding_refused=3\n";
    let status = NodeStatus::parse(text);
    assert_eq!(status.map(|status| status.render()), Ok(text.to_owned()));
}
