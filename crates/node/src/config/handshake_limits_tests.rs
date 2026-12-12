// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake limits: the timeout (`--handshake-timeout-secs`), the pending
//! share of a source prefix (`--max-pending-per-prefix`) and the reserve of
//! established slots for the `--peer` list (`--peer-reserved-slots`): their
//! defaults, the values at, one below and one above each end of their ranges, the
//! two rules that tie the share to the other limits, and what the gate is given.

use std::time::Duration;

use libp2p::PeerId;

use super::test_support::parse;

/// The refusal of a configuration, or `None` when it is valid.
fn refusal(flags: &[&str]) -> Option<String> {
    parse(flags).validate().err()
}

fn named(flags: &[&str], flag: &str) -> String {
    let message = refusal(flags).unwrap_or_else(|| panic!("{flags:?} was accepted"));
    assert!(message.contains(flag), "{flags:?}: {message}");
    message
}

#[test]
fn the_defaults_are_five_seconds_eight_and_fifteen() {
    let config = parse(&[]);
    config.validate().unwrap();
    assert_eq!(config.handshake_timeout_secs, 5);
    assert_eq!(config.max_pending_per_prefix, 8);
    assert_eq!(config.peer_reserved_slots, 15);
    let limits = config.gate_limits().unwrap();
    assert_eq!(limits.handshake_timeout, Duration::from_secs(5));
    assert_eq!(limits.max_pending_per_prefix, 8);
    assert_eq!(limits.peer_reserved_slots, 15);
}

#[test]
fn the_default_pending_share_is_16_connections_over_2_per_client_device() {
    // 8 devices of one household, one handshake each in flight.
    let config = parse(&[]);
    assert_eq!(
        config.max_incoming_per_prefix / 2,
        config.max_pending_per_prefix
    );
}

// ------------------------------------------------------------ the timeout

#[test]
fn the_handshake_timeout_is_accepted_at_2_and_10_seconds() {
    for seconds in ["2", "10"] {
        let config = parse(&["--handshake-timeout-secs", seconds]);
        config.validate().unwrap();
        assert_eq!(
            config.gate_limits().unwrap().handshake_timeout,
            Duration::from_secs(seconds.parse().unwrap())
        );
    }
}

#[test]
fn the_handshake_timeout_is_refused_at_1_and_11_seconds_and_at_the_extremes() {
    for seconds in ["0", "1", "11", "4294967295"] {
        let message = named(
            &["--handshake-timeout-secs", seconds],
            "--handshake-timeout-secs",
        );
        assert!(message.contains("2 to 10"), "{seconds}: {message}");
    }
}

// ------------------------------------------------------- the pending share

#[test]
fn the_pending_share_is_accepted_from_1_to_15_at_the_defaults() {
    for share in ["1", "15"] {
        parse(&["--max-pending-per-prefix", share])
            .validate()
            .unwrap();
    }
}

#[test]
fn the_pending_share_is_refused_at_0_and_at_16_at_the_defaults() {
    // 16 is at most `--max-incoming-per-prefix` but 8 x 16 = 128 is not below the
    // pool of 128: eight prefixes would no longer be needed.
    for share in ["0", "16", "17"] {
        let message = named(
            &["--max-pending-per-prefix", share],
            "--max-pending-per-prefix",
        );
        assert!(message.contains("1 to 15"), "{share}: {message}");
    }
}

#[test]
fn the_pending_share_must_not_exceed_the_share_of_a_prefix() {
    // The pool allows 8 x 8 < 100; the prefix holds 4.
    let flags = |share: &'static str| {
        [
            "--max-pending-incoming",
            "100",
            "--max-incoming-per-prefix",
            "4",
            "--peer-reserved-slots",
            "3",
            "--max-pending-per-prefix",
            share,
        ]
    };
    parse(&flags("4")).validate().unwrap();
    named(&flags("5"), "--max-pending-per-prefix");
}

#[test]
fn eight_times_the_pending_share_must_stay_below_the_pool() {
    let flags = |pool: &'static str, share: &'static str| {
        [
            "--max-pending-incoming",
            pool,
            "--max-pending-per-prefix",
            share,
        ]
    };
    // A pool of 65: 8 x 8 = 64 is below it. A pool of 64: it is not, 7 is.
    parse(&flags("65", "8")).validate().unwrap();
    named(&flags("64", "8"), "--max-pending-per-prefix");
    parse(&flags("64", "7")).validate().unwrap();
}

#[test]
fn a_pool_of_eight_or_fewer_leaves_no_valid_pending_share() {
    for pool in ["1", "8"] {
        let message = named(&["--max-pending-incoming", pool], "--max-pending-incoming");
        assert!(message.contains("above 8"), "{pool}: {message}");
    }
    parse(&[
        "--max-pending-incoming",
        "9",
        "--max-pending-per-prefix",
        "1",
    ])
    .validate()
    .unwrap();
}

// ------------------------------------------------------------ the reserve

#[test]
fn the_reserve_is_accepted_from_0_to_15_at_the_defaults() {
    for slots in ["0", "15"] {
        parse(&["--peer-reserved-slots", slots]).validate().unwrap();
    }
}

#[test]
fn the_reserve_is_refused_at_the_share_of_a_prefix_and_above() {
    // A reserve at the share of 16 would let 7 prefixes hold the strangers' slots.
    for slots in ["16", "17", "4294967295"] {
        let message = named(&["--peer-reserved-slots", slots], "--peer-reserved-slots");
        assert!(message.contains("0 to 15"), "{slots}: {message}");
    }
}

#[test]
fn the_reserve_follows_the_share_of_a_prefix() {
    let flags = |share: &'static str, slots: &'static str| {
        [
            "--max-incoming-per-prefix",
            share,
            "--max-pending-per-prefix",
            "1",
            "--peer-reserved-slots",
            slots,
        ]
    };
    parse(&flags("5", "4")).validate().unwrap();
    named(&flags("5", "5"), "--peer-reserved-slots");
    // A share of 1 leaves a reserve of 0 only.
    parse(&flags("1", "0")).validate().unwrap();
    named(&flags("1", "1"), "--peer-reserved-slots");
}

// ------------------------------------------------------------- the gate

#[test]
fn the_gate_is_given_the_distinct_peer_ids_of_the_peer_list() {
    let first = PeerId::random();
    let second = PeerId::random();
    let address = |peer: &PeerId| format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}");
    let (first_address, second_address) = (address(&first), address(&second));
    let config = parse(&[
        "--peer",
        &first_address,
        "--peer",
        &second_address,
        "--peer",
        &first_address,
    ]);
    let gate = config.gate_config().unwrap();
    assert_eq!(gate.configured_peers.len(), 2);
    assert!(gate.configured_peers.contains(&first));
    assert!(gate.configured_peers.contains(&second));
    assert_eq!(gate.limits, config.gate_limits().unwrap());
    assert!(
        parse(&[])
            .gate_config()
            .unwrap()
            .configured_peers
            .is_empty()
    );
}

#[test]
fn the_flags_have_their_environment_variables() {
    use clap::CommandFactory as _;
    let command = super::Config::command();
    for (flag, variable) in [
        ("handshake-timeout-secs", "PIGEON_HANDSHAKE_TIMEOUT_SECS"),
        ("max-pending-per-prefix", "PIGEON_MAX_PENDING_PER_PREFIX"),
        ("peer-reserved-slots", "PIGEON_PEER_RESERVED_SLOTS"),
    ] {
        let argument = command
            .get_arguments()
            .find(|argument| argument.get_long() == Some(flag))
            .unwrap_or_else(|| panic!("--{flag} is not defined"));
        assert_eq!(
            argument.get_env().and_then(|env| env.to_str()),
            Some(variable)
        );
    }
}
