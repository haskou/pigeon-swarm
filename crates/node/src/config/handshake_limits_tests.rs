// SPDX-License-Identifier: AGPL-3.0-only
//! The handshake limits: the timeout (`--handshake-timeout-secs`), the pending
//! share of a source prefix (`--max-pending-per-prefix`) and the reserve of
//! established slots for the `--peer` list (`--peer-reserved-slots`): their
//! defaults, the values at, one below and one above each end of their ranges, the
//! two rules that tie the share to the other limits, and what the gate is given;
//! and the caps of one IPv6 `/48` and one IPv6 `/32` (`--max-pending-per-ipv6-48`,
//! `--max-incoming-per-ipv6-48`, `--max-pending-per-ipv6-32`,
//! `--max-incoming-per-ipv6-32`) with the order rules that tie them to the shares of
//! a prefix and to the totals; and the two settings of QUIC
//! (`--max-pending-quic-incoming`, `--max-waiting-quic-incoming`); and the pool that must
//! hold the slots kept for the `--private-peer` list.

use std::time::Duration;

use libp2p::PeerId;

use super::test_support::{parse, private_peers};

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
    // The /48 handshake cap is at least the share of a prefix, so 15 needs it at 15.
    for share in ["1", "15"] {
        parse(&[
            "--max-pending-per-prefix",
            share,
            "--max-pending-per-ipv6-48",
            if share == "1" { "8" } else { "15" },
        ])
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
            "--max-pending-per-ipv6-48",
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
        "--max-pending-per-ipv6-48",
        "1",
        "--max-pending-per-ipv6-32",
        "9",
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
        (
            "max-pending-quic-incoming",
            "PIGEON_MAX_PENDING_QUIC_INCOMING",
        ),
        (
            "max-waiting-quic-incoming",
            "PIGEON_MAX_WAITING_QUIC_INCOMING",
        ),
        ("max-pending-per-ipv6-48", "PIGEON_MAX_PENDING_PER_IPV6_48"),
        (
            "max-incoming-per-ipv6-48",
            "PIGEON_MAX_INCOMING_PER_IPV6_48",
        ),
        ("max-pending-per-ipv6-32", "PIGEON_MAX_PENDING_PER_IPV6_32"),
        (
            "max-incoming-per-ipv6-32",
            "PIGEON_MAX_INCOMING_PER_IPV6_32",
        ),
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

// ------------------------------------------------- the IPv6 /48 and /32 caps

/// `flags` as a start: each value of `(flag, value)` pairs, flattened.
fn pairs(flags: &[(&str, &str)]) -> Vec<String> {
    flags
        .iter()
        .flat_map(|(flag, value)| [(*flag).to_owned(), (*value).to_owned()])
        .collect()
}

/// The refusal of `flags`, as one flag and value pairs, or `None` when valid.
fn refusal_of(flags: &[(&str, &str)]) -> Option<String> {
    let owned = pairs(flags);
    let borrowed: Vec<&str> = owned.iter().map(String::as_str).collect();
    refusal(&borrowed)
}

/// The flags start, and the gate is given what they say.
fn starts(flags: &[(&str, &str)]) {
    assert_eq!(refusal_of(flags), None, "{flags:?}");
}

/// The flags are refused, and the refusal names `flag`.
fn refused_naming(flags: &[(&str, &str)], flag: &str) -> String {
    let message = refusal_of(flags).unwrap_or_else(|| panic!("{flags:?} was accepted"));
    assert!(message.contains(flag), "{flags:?}: {message}");
    message
}

const PENDING_48: &str = "--max-pending-per-ipv6-48";
const INCOMING_48: &str = "--max-incoming-per-ipv6-48";
const PENDING_32: &str = "--max-pending-per-ipv6-32";
const INCOMING_32: &str = "--max-incoming-per-ipv6-32";

#[test]
fn the_ipv6_caps_default_to_8_16_32_and_64_and_reach_the_gate() {
    let config = parse(&[]);
    config.validate().unwrap();
    let limits = config.gate_limits().unwrap();
    assert_eq!(
        (
            config.max_pending_per_ipv6_48,
            config.max_incoming_per_ipv6_48,
            config.max_pending_per_ipv6_32,
            config.max_incoming_per_ipv6_32
        ),
        (8, 16, 32, 64)
    );
    assert_eq!(
        (
            limits.max_pending_per_ipv6_48,
            limits.max_incoming_per_ipv6_48,
            limits.max_pending_per_ipv6_32,
            limits.max_incoming_per_ipv6_32
        ),
        (8, 16, 32, 64)
    );
}

#[test]
fn every_default_ipv6_cap_sits_below_its_total() {
    let config = parse(&[]);
    assert!(config.max_pending_per_ipv6_32 < config.max_pending_incoming);
    assert!(config.max_incoming_per_ipv6_32 < config.max_incoming_connections);
}

#[test]
fn a_zero_ipv6_cap_is_refused() {
    for flag in [PENDING_48, INCOMING_48, PENDING_32, INCOMING_32] {
        let message = refused_naming(&[(flag, "0")], flag);
        assert!(message.contains("greater than zero"), "{flag}: {message}");
    }
}

#[test]
fn the_32_combined_cap_is_from_the_prefix_share_to_the_total() {
    // At the defaults: 16 to 118. At 16 the other caps must fit under it.
    starts(&[(INCOMING_32, "118")]);
    starts(&[(INCOMING_32, "16"), (PENDING_32, "16")]);
    for value in ["15", "119"] {
        let message = refused_naming(&[(INCOMING_32, value)], INCOMING_32);
        assert!(message.contains("16 to 118"), "{value}: {message}");
    }
}

#[test]
fn the_48_combined_cap_is_from_the_prefix_share_to_the_32_combined_cap() {
    starts(&[(INCOMING_48, "16")]);
    starts(&[(INCOMING_48, "64")]);
    for value in ["15", "65"] {
        let message = refused_naming(&[(INCOMING_48, value)], INCOMING_48);
        assert!(message.contains("16 to 64"), "{value}: {message}");
    }
    // The range follows the /32 cap.
    starts(&[(INCOMING_32, "100"), (INCOMING_48, "100")]);
    refused_naming(&[(INCOMING_32, "100"), (INCOMING_48, "101")], INCOMING_48);
}

#[test]
fn the_32_handshake_cap_is_from_the_prefix_share_to_the_least_of_the_pool_and_its_combined_cap() {
    starts(&[(PENDING_32, "8")]);
    starts(&[(PENDING_32, "64")]);
    for value in ["7", "65"] {
        let message = refused_naming(&[(PENDING_32, value)], PENDING_32);
        assert!(message.contains("8 to 64"), "{value}: {message}");
    }
    // The pool binds when it is the smaller: 100 handshakes, 118 connections.
    let pool = |value: &'static str| {
        [
            ("--max-pending-incoming", "100"),
            (INCOMING_32, "118"),
            (PENDING_32, value),
        ]
    };
    starts(&pool("100"));
    let message = refused_naming(&pool("101"), PENDING_32);
    assert!(message.contains("8 to 100"), "{message}");
}

#[test]
fn the_48_handshake_cap_is_from_the_prefix_share_to_the_least_of_four_bounds() {
    // At the defaults the bounds are 15 (8 x 15 < 128), 16 (the combined cap) and 32.
    starts(&[(PENDING_48, "8")]);
    starts(&[(PENDING_48, "15")]);
    for value in ["7", "16"] {
        let message = refused_naming(&[(PENDING_48, value)], PENDING_48);
        assert!(message.contains("8 to 15"), "{value}: {message}");
    }
}

#[test]
fn eight_times_the_48_handshake_cap_must_stay_below_the_pool() {
    let flags = |pool: &'static str, share: &'static str| {
        [
            ("--max-pending-incoming", pool),
            ("--max-pending-per-prefix", "7"),
            (PENDING_48, share),
        ]
    };
    // A pool of 64: 8 x 7 = 56 is below it, 8 x 8 = 64 is not. A pool of 65: 8 is.
    starts(&flags("64", "7"));
    refused_naming(&flags("64", "8"), PENDING_48);
    starts(&flags("65", "8"));
    refused_naming(&flags("65", "9"), PENDING_48);
}

#[test]
fn the_32_handshake_cap_has_no_eight_times_rule() {
    // 8 x 32 = 256 is not below the pool of 128, and the cap is valid.
    starts(&[(PENDING_32, "32")]);
    // It may equal the pool when its combined cap allows: it only switches the level off.
    starts(&[
        ("--max-incoming-connections", "128"),
        (PENDING_32, "128"),
        (INCOMING_32, "128"),
    ]);
}

#[test]
fn the_48_handshake_cap_is_at_most_the_32_handshake_cap() {
    starts(&[(PENDING_32, "8"), (PENDING_48, "8")]);
    let message = refused_naming(&[(PENDING_32, "8"), (PENDING_48, "9")], PENDING_48);
    assert!(message.contains("8 to 8"), "{message}");
}

#[test]
fn each_handshake_cap_is_at_most_its_combined_cap() {
    // A /48 of 4 connections holds at most 4 handshakes.
    let narrow = [
        ("--max-incoming-per-prefix", "4"),
        ("--max-pending-per-prefix", "2"),
        ("--peer-reserved-slots", "3"),
        (INCOMING_48, "4"),
    ];
    let with = |flag: &'static str, value: &'static str| {
        let mut flags = narrow.to_vec();
        flags.push((flag, value));
        flags
    };
    starts(&with(PENDING_48, "4"));
    refused_naming(&with(PENDING_48, "5"), PENDING_48);
    // A /32 of 8 connections holds at most 8 handshakes.
    let wide = |value: &'static str| {
        [
            ("--max-incoming-per-prefix", "4"),
            ("--max-pending-per-prefix", "2"),
            ("--peer-reserved-slots", "3"),
            (INCOMING_48, "8"),
            (INCOMING_32, "8"),
            (PENDING_32, value),
            (PENDING_48, "8"),
        ]
    };
    starts(&wide("8"));
    refused_naming(&wide("9"), PENDING_32);
}

#[test]
fn a_share_equal_to_its_total_with_equal_ipv6_caps_still_starts() {
    starts(&[
        ("--max-incoming-per-prefix", "118"),
        ("--peer-reserved-slots", "117"),
        (INCOMING_48, "118"),
        (INCOMING_32, "118"),
        (PENDING_32, "118"),
    ]);
    // The same with a pool equal to its caps on the handshake side.
    starts(&[
        ("--max-pending-incoming", "118"),
        (PENDING_32, "118"),
        (INCOMING_32, "118"),
        (INCOMING_48, "118"),
    ]);
}

#[test]
fn the_ipv6_caps_are_ordered_prefix_then_48_then_32_in_the_combined_stage() {
    // Combined: s56 <= c48 <= c32 <= total.
    starts(&[(INCOMING_48, "20"), (INCOMING_32, "20"), (PENDING_32, "20")]);
    refused_naming(&[(INCOMING_48, "21"), (INCOMING_32, "20")], INCOMING_48);
    refused_naming(
        &[
            ("--max-incoming-per-prefix", "17"),
            ("--peer-reserved-slots", "0"),
            (INCOMING_48, "16"),
        ],
        INCOMING_48,
    );
}

#[test]
fn a_refused_ipv6_cap_names_no_address() {
    for (flag, value) in [(INCOMING_32, "129"), (PENDING_48, "16"), (PENDING_32, "65")] {
        let message = refused_naming(&[(flag, value)], flag);
        assert!(
            !message.contains("::") && !message.contains('.'),
            "{message}"
        );
    }
}

// ------------------------------------------------------- the settings of QUIC

const PENDING_QUIC: &str = "--max-pending-quic-incoming";
const WAITING_QUIC: &str = "--max-waiting-quic-incoming";

#[test]
fn the_quic_slots_and_the_waiting_attempts_default_to_256_and_reach_the_gate() {
    let config = parse(&[]);
    config.validate().unwrap();
    let gate = config.gate_config().unwrap();
    assert_eq!(
        (gate.limits.max_pending_quic, gate.max_waiting_quic),
        (256, 256)
    );
    // The defaults need no fewer sources than TCP does: 32 IPv4 addresses.
    assert_eq!(
        gate.limits
            .max_pending_quic
            .div_ceil(gate.limits.max_pending_per_prefix),
        32
    );
}

#[test]
fn the_quic_settings_reach_the_gate_and_leave_the_tcp_slots_alone() {
    let config = parse(&[PENDING_QUIC, "300", WAITING_QUIC, "70"]);
    config.validate().unwrap();
    let gate = config.gate_config().unwrap();
    assert_eq!(
        (gate.limits.max_pending_quic, gate.max_waiting_quic),
        (300, 70)
    );
    assert_eq!(gate.limits.max_pending_incoming, 128);
}

#[test]
fn quic_settings_of_zero_are_refused() {
    for flag in [PENDING_QUIC, WAITING_QUIC] {
        refused_naming(&[(flag, "0")], flag);
    }
}

#[test]
fn quic_settings_are_accepted_at_4096_and_refused_above() {
    for flag in [PENDING_QUIC, WAITING_QUIC] {
        starts(&[(flag, "4096")]);
        for value in ["4097", "4294967295"] {
            let message = refused_naming(&[(flag, value)], flag);
            assert!(message.contains("4096"), "{flag} {value}: {message}");
        }
    }
    starts(&[(WAITING_QUIC, "1")]);
}

#[test]
fn the_quic_slots_are_above_eight_times_the_share_of_a_prefix_and_of_a_48() {
    // At the defaults both shares are 8.
    starts(&[(PENDING_QUIC, "65")]);
    let message = refused_naming(&[(PENDING_QUIC, "64")], PENDING_QUIC);
    assert!(message.contains("above 64"), "{message}");
    // The share of a /48 binds alone, at 9.
    starts(&[(PENDING_48, "9"), (PENDING_QUIC, "73")]);
    let message = refused_naming(&[(PENDING_48, "9"), (PENDING_QUIC, "72")], PENDING_QUIC);
    assert!(message.contains("above 72"), "{message}");
    // A lower share of a prefix moves nothing while the share of a /48 stays.
    refused_naming(
        &[("--max-pending-per-prefix", "1"), (PENDING_QUIC, "64")],
        PENDING_QUIC,
    );
}

#[test]
fn the_quic_slots_are_not_below_the_handshake_share_of_a_32() {
    let with = |slots: &'static str| {
        [
            ("--max-pending-per-prefix", "1"),
            (PENDING_48, "1"),
            (PENDING_32, "40"),
            (PENDING_QUIC, slots),
        ]
    };
    starts(&with("40"));
    let message = refused_naming(&with("39"), PENDING_QUIC);
    assert!(message.contains(PENDING_32), "{message}");
}

// ------------------------------------- the slots kept for listed addresses

#[test]
fn the_pool_must_hold_the_reserve_beside_eight_shares() {
    const POOL: &str = "--max-pending-incoming";
    // The pool, the share of a prefix and of a /48, the listed addresses, and what the
    // pool must be above when it is refused.
    let rows = [
        ("11", "1", 1, None),
        ("10", "1", 1, Some(10)),
        ("25", "1", 8, None),
        ("24", "1", 8, Some(24)),
        ("128", "15", 1, None),
        ("128", "15", 3, None),
        ("128", "15", 4, Some(128)),
        ("128", "14", 4, None),
        ("128", "14", 7, None),
        ("128", "15", 7, Some(134)),
        ("128", "13", 8, None),
        ("128", "14", 8, Some(128)),
        ("9", "1", 0, None),
    ];
    let mut wrong = Vec::new();
    for (pool, share, addresses, above) in rows {
        // The network with the most addresses decides, wherever it stands in the list.
        let others = addresses.min(1);
        for (first, second) in [(addresses, others), (others, addresses)] {
            let mut flags = vec![
                ("--private-network", "0a,0b"),
                (POOL, pool),
                ("--max-pending-per-prefix", share),
                (PENDING_48, share),
                (PENDING_32, if share == "1" { "8" } else { "32" }),
            ];
            let peers = [private_peers("0a", first), private_peers("0b", second)].concat();
            flags.extend(peers.iter().map(|peer| ("--private-peer", peer.as_str())));
            let expected = above.map(|above: u32| {
                format!(
                    "--max-pending-incoming must be above {above}: 8 times \
                     --max-pending-per-ipv6-48, and 2 more for each address in the \
                     --private-peer list of one network"
                )
            });
            let refused = refusal_of(&flags);
            if refused != expected {
                wrong.push((pool, share, first, second, refused));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "pool, share, addresses of each network: {wrong:#?}"
    );
}

#[test]
fn the_share_of_a_48_decides_what_the_pool_must_hold() {
    // A share of 1 for a prefix and of 15 for a /48: the larger one is the hard case.
    let peers = private_peers("0a", 4);
    let mut flags = vec![
        ("--private-network", "0a"),
        ("--max-pending-per-prefix", "1"),
        (PENDING_48, "15"),
    ];
    flags.extend(peers.iter().map(|peer| ("--private-peer", peer.as_str())));
    refused_naming(&flags, PENDING_48);
}
