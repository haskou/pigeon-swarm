// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the options of the circuit relay and of what the start-up validation refuses.

use clap::{CommandFactory as _, Parser as _};

use super::{Config, test_support::parse};

/// A node that is a relay with `reservations` places.
fn relay(reservations: u32) -> Config {
    let mut config = parse(&[]);
    config.relay.relay_server = true;
    config.relay.max_relay_reservations = reservations;
    config
}

#[test]
fn the_relay_has_three_options_and_is_off_by_default() {
    let options: Vec<(String, String, String)> = Config::command()
        .get_arguments()
        .filter(|option| {
            let name = option.get_long().unwrap_or_default();
            name.contains("relay") && name != "relays"
        })
        .map(|option| {
            let text = |value: Option<&std::ffi::OsStr>| {
                value.unwrap_or_default().to_string_lossy().into_owned()
            };
            (
                option.get_long().unwrap().to_owned(),
                text(option.get_env()),
                text(option.get_default_values().first().map(AsRef::as_ref)),
            )
        })
        .collect();

    let expected = [
        ("relay-server", "PIGEON_RELAY_SERVER", "false"),
        (
            "max-relay-reservations",
            "PIGEON_MAX_RELAY_RESERVATIONS",
            "32",
        ),
        ("max-relay-circuits", "PIGEON_MAX_RELAY_CIRCUITS", "16"),
    ]
    .map(|(name, variable, default)| (name.to_owned(), variable.to_owned(), default.to_owned()));
    assert_eq!(options, expected);
}

#[test]
fn the_options_reach_the_limits_of_the_relay() {
    let config = Config::try_parse_from([
        "pigeon-node",
        "--relay-server",
        "true",
        "--max-relay-reservations",
        "9",
        "--max-relay-circuits",
        "7",
    ]);
    let refusal = config.as_ref().err().map(clap::Error::kind);
    assert_eq!(refusal, None, "the options are known");

    let config = config.unwrap();
    config.validate().unwrap();
    let settings = config.relay_limits().unwrap().unwrap().settings();
    assert_eq!((settings.max_reservations, settings.max_circuits), (9, 7));
    let off = parse(&["--relay-server", "false"]);
    assert_eq!(off.relay_limits(), Ok(None));
    assert_eq!(parse(&[]).relay_limits(), Ok(None));
}

#[test]
fn a_number_out_of_range_stops_the_start_with_the_relay_on_or_off() {
    for on in [false, true] {
        for value in [0, 65] {
            let mut config = relay(value);
            config.relay.relay_server = on;
            assert_eq!(
                config.validate(),
                Err("--max-relay-reservations must be 1 to 64".to_owned())
            );
            let mut config = relay(1);
            config.relay.relay_server = on;
            config.relay.max_relay_circuits = value;
            assert_eq!(
                config.validate(),
                Err("--max-relay-circuits must be 1 to 64".to_owned())
            );
        }
    }
}

#[test]
fn a_relay_takes_at_most_half_of_the_connections_of_the_public_network() {
    let refusal = |config: &Config| config.validate().err().unwrap_or_default();
    // 118 connections by default.
    assert_eq!(relay(59).validate(), Ok(()));
    let above = refusal(&relay(60));
    assert!(above.contains("at most 59"), "{above:?}");

    // The private networks take their connections first.
    let shared = |reservations| {
        let mut config = parse(&[
            "--private-network",
            "70",
            "--private-max-incoming-connections",
            "18",
            "--max-incoming-per-ipv6-32",
            "64",
        ]);
        config.relay = relay(reservations).relay;
        config
    };
    assert_eq!(shared(50).public_incoming_connections(), 100);
    assert_eq!(shared(50).validate(), Ok(()));
    let above = refusal(&shared(51));
    assert!(above.contains("at most 50"), "{above:?}");

    let mut off = relay(60);
    off.relay.relay_server = false;
    assert_eq!(off.validate(), Ok(()), "a node that is no relay");
}

#[test]
fn a_relay_does_not_start_with_fewer_than_three_streams_a_connection() {
    let with = |on, streams| {
        let mut config = relay(32);
        config.relay.relay_server = on;
        config.max_streams_per_connection = streams;
        config.validate()
    };

    for streams in [1, 2] {
        let refusal = with(true, streams).err().unwrap_or_default();
        assert!(
            refusal.contains("--max-streams-per-connection of 3 or more"),
            "{streams}: {refusal:?}"
        );
        assert_eq!(with(false, streams), Ok(()));
    }
    assert_eq!(with(true, 3), Ok(()));
}

mod client;
