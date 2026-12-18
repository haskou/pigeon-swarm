// SPDX-License-Identifier: AGPL-3.0-only
//! Every flag and its value parser, read through the public `clap` entry
//! points (`try_parse_from`), so the same tests prove the derive definition
//! and the builder definition that replaced it. The defaults are compared
//! with the guide by `guide_tests`.
//!
//! The environment variables of the flags are proved with the real binary in
//! `tests/integration/node_surface.rs`: a unit test cannot set a variable.

use std::{num::NonZeroU32, path::PathBuf};

use clap::Parser as _;
use libp2p::PeerId;

use super::{Config, MailboxAdmissionMode, parse_peer_addr};

fn parse(extra: &[&str]) -> Result<Config, clap::Error> {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments)
}

fn refusal(extra: &[&str]) -> clap::error::ErrorKind {
    parse(extra).unwrap_err().kind()
}

#[test]
fn every_serving_flag_sets_its_own_field() {
    let peer = format!("/ip4/10.0.0.1/tcp/4001/p2p/{}", PeerId::random());
    let config = parse(&[
        "--listen",
        "/ip4/127.0.0.1/tcp/1",
        "--peer",
        &peer,
        "--data-dir",
        "/d",
        "--max-total-bytes",
        "101",
        "--max-blobs-per-mailbox",
        "102",
        "--redial-secs",
        "103",
        "--request-timeout-secs",
        "104",
        "--idle-timeout-secs",
        "105",
        "--challenge-ttl-secs",
        "106",
        "--requests-per-second",
        "115",
        "--request-burst",
        "116",
    ])
    .unwrap();

    assert_eq!(config.listen.len(), 1);
    assert_eq!(config.listen[0].to_string(), "/ip4/127.0.0.1/tcp/1");
    assert_eq!(config.peers.len(), 1);
    assert_eq!(config.peers[0].addr.to_string(), peer);
    assert_eq!(config.data_dir, PathBuf::from("/d"));
    assert_eq!(config.max_total_bytes, 101);
    assert_eq!(config.max_blobs_per_mailbox, 102);
    assert_eq!(config.redial_secs, 103);
    assert_eq!(config.request_timeout_secs, 104);
    assert_eq!(config.idle_timeout_secs, 105);
    assert_eq!(config.challenge_ttl_secs, 106);
    assert_eq!(config.requests_per_second, NonZeroU32::new(115).unwrap());
    assert_eq!(config.request_burst, NonZeroU32::new(116).unwrap());
}

#[test]
fn every_challenge_limit_flag_sets_its_own_field() {
    let config = parse(&[
        "--max-challenges",
        "107",
        "--max-challenges-per-peer",
        "108",
        "--max-challenges-per-prefix",
        "109",
    ])
    .unwrap();

    assert_eq!(config.max_challenges, 107);
    assert_eq!(config.max_challenges_per_peer, 108);
    assert_eq!(config.max_challenges_per_prefix, 109);
}

#[test]
fn every_connection_limit_flag_sets_its_own_field() {
    let config = parse(&[
        "--max-incoming-connections",
        "109",
        "--max-parked-request-buckets",
        "138",
        "--max-pending-incoming",
        "110",
        "--max-connections-per-peer",
        "111",
        "--max-incoming-per-prefix",
        "112",
        "--max-pending-per-prefix",
        "117",
        "--max-pending-per-ipv6-48",
        "140",
        "--max-incoming-per-ipv6-48",
        "141",
        "--max-pending-per-ipv6-32",
        "142",
        "--max-incoming-per-ipv6-32",
        "143",
        "--peer-reserved-slots",
        "118",
        "--handshake-timeout-secs",
        "119",
        "--max-streams-per-connection",
        "77",
        "--ipv4-prefix-bits",
        "113",
        "--ipv6-prefix-bits",
        "114",
    ])
    .unwrap();

    assert_eq!(config.max_incoming_connections, 109);
    assert_eq!(config.max_parked_request_buckets, 138);
    assert_eq!(config.max_pending_incoming, 110);
    assert_eq!(config.max_connections_per_peer, 111);
    assert_eq!(config.max_incoming_per_prefix, 112);
    assert_eq!(config.max_pending_per_prefix, 117);
    assert_eq!(config.max_pending_per_ipv6_48, 140);
    assert_eq!(config.max_incoming_per_ipv6_48, 141);
    assert_eq!(config.max_pending_per_ipv6_32, 142);
    assert_eq!(config.max_incoming_per_ipv6_32, 143);
    assert_eq!(config.peer_reserved_slots, 118);
    assert_eq!(config.handshake_timeout_secs, 119);
    assert_eq!(config.max_streams_per_connection, 77);
    assert_eq!(config.ipv4_prefix_bits, 113);
    assert_eq!(config.ipv6_prefix_bits, 114);
}

#[test]
fn every_mailbox_admission_flag_sets_its_own_field() {
    let config = parse(&[
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "117",
        "--mailbox-prefix-divisor",
        "137",
    ])
    .unwrap();

    assert_eq!(config.mailbox_admission.mode, MailboxAdmissionMode::Open);
    assert_eq!(config.mailbox_admission.max_mailboxes, Some(117));
    assert_eq!(config.mailbox_admission.prefix_divisor, 137);
}

#[test]
fn every_policy_and_limit_flag_sets_its_own_field() {
    let config = parse(&[
        "--allow-new-identities",
        "--max-identities",
        "118",
        "--served-network",
        "70",
        "--prekey-requester-per-hour",
        "119",
        "--prekey-requester-burst",
        "120",
        "--prekey-target-per-hour",
        "121",
        "--max-one-time-prekeys-per-device",
        "122",
        "--intro-budget-bytes",
        "123",
        "--intro-linking-reserve-bytes",
        "124",
        "--intro-expiry-days",
        "125",
        "--intro-expiry-sweep-secs",
        "126",
        "--intro-requester-per-hour",
        "127",
        "--intro-requester-burst",
        "128",
        "--intro-target-per-hour",
        "129",
        "--intro-prefix-per-hour",
        "130",
        "--intro-prefix-burst",
        "131",
        "--intro-prefix-queue-divisor",
        "137",
        "--linking-publish-per-hour",
        "132",
        "--linking-publish-burst",
        "133",
        "--put-replay-window-secs",
        "134",
        "--status-interval-secs",
        "135",
        "--status-max-age-secs",
        "136",
    ])
    .unwrap();

    assert!(config.identity_admission.allow_new_identities);
    assert_eq!(config.identity_admission.max_identities, Some(118));
    assert_eq!(config.identity_admission.served_networks, ["70"]);
    assert_eq!(config.prekey_requester_per_hour, 119);
    assert_eq!(config.prekey_requester_burst, 120);
    assert_eq!(config.prekey_target_per_hour, 121);
    assert_eq!(config.max_one_time_prekeys_per_device, 122);
    assert_eq!(config.intro.intro_budget_bytes, Some(123));
    assert_eq!(config.intro.intro_linking_reserve_bytes, Some(124));
    assert_eq!(config.intro.intro_expiry_days, 125);
    assert_eq!(config.intro.intro_expiry_sweep_secs, 126);
    assert_eq!(config.intro.intro_requester_per_hour, 127);
    assert_eq!(config.intro.intro_requester_burst, 128);
    assert_eq!(config.intro.intro_target_per_hour, 129);
    assert_eq!(config.intro.intro_prefix_per_hour, 130);
    assert_eq!(config.intro.intro_prefix_burst, 131);
    assert_eq!(config.intro.intro_prefix_queue_divisor, 137);
    assert_eq!(config.intro.linking.linking_publish_per_hour, 132);
    assert_eq!(config.intro.linking.linking_publish_burst, 133);
    assert_eq!(config.write.put_replay_window_secs, 134);
    assert_eq!(config.status_interval_secs, 135);
    assert_eq!(config.status_max_age_secs, 136);
}

#[test]
fn a_repeated_listen_peer_or_served_network_flag_collects_every_value() {
    let first = format!("/ip4/10.0.0.1/tcp/1/p2p/{}", PeerId::random());
    let second = format!("/ip4/10.0.0.2/tcp/2/p2p/{}", PeerId::random());
    let config = parse(&[
        "--listen",
        "/ip4/127.0.0.1/tcp/1",
        "--listen",
        "/ip4/127.0.0.1/tcp/2",
        "--peer",
        &first,
        "--peer",
        &second,
        "--served-network",
        "70",
        "--served-network",
        "71,72",
    ])
    .unwrap();
    assert_eq!(config.listen.len(), 2);
    assert_eq!(
        config
            .peers
            .iter()
            .map(|peer| peer.addr.to_string())
            .collect::<Vec<_>>(),
        [first, second]
    );
    assert_eq!(
        config.identity_admission.served_networks,
        ["70", "71", "72"]
    );
}

/// Whether `protocols` is exactly an IP address followed by a TCP port: the
/// positive form of "the default listen surface has no UDP". A test that looked
/// for the text `quic-v1` would miss `/quic` (draft 29) or any other UDP form.
fn is_ip_then_tcp(protocols: &[libp2p::multiaddr::Protocol<'_>]) -> bool {
    use libp2p::multiaddr::Protocol;
    matches!(
        protocols,
        [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(_)]
    )
}

// The default node has no QUIC listener (threat model section 2.9, "Residual,
// QUIC listener turned on by its owner").
#[test]
fn default_listen_addresses_are_plain_tcp_only() {
    let config = parse(&[]).unwrap();
    assert!(
        !config.listen.is_empty(),
        "a node with no default listens nowhere"
    );
    for address in &config.listen {
        let protocols: Vec<_> = address.iter().collect();
        assert!(
            is_ip_then_tcp(&protocols),
            "the default {address} is not plain TCP"
        );
    }
}

#[test]
fn an_ip_and_tcp_address_is_the_plain_tcp_form_and_other_forms_are_not() {
    for (text, plain) in [
        ("/ip4/0.0.0.0/tcp/0", true),
        ("/ip6/::/tcp/0", true),
        ("/ip4/0.0.0.0/udp/0/quic-v1", false),
        ("/ip4/0.0.0.0/udp/0/quic", false),
        ("/ip4/0.0.0.0/udp/0", false),
        ("/ip4/0.0.0.0/tcp/0/ws", false),
    ] {
        let address: libp2p::Multiaddr = text.parse().unwrap();
        let protocols: Vec<_> = address.iter().collect();
        assert_eq!(is_ip_then_tcp(&protocols), plain, "{text}");
    }
}

// The variable `PIGEON_LISTEN` has the same value delimiter as the flag (its
// binary-level proof is `node_surface`); a unit test cannot set it.
#[test]
fn an_owner_quic_listen_address_is_parsed_and_validated() {
    let quic = "/ip4/0.0.0.0/udp/4001/quic-v1";
    let alone = parse(&["--listen", quic]).unwrap();
    alone.validate().unwrap();
    assert_eq!(
        alone
            .listen
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [quic]
    );
    let together = parse(&["--listen", &format!("/ip4/0.0.0.0/tcp/4001,{quic}")]).unwrap();
    together.validate().unwrap();
    assert_eq!(together.listen.len(), 2);
    let repeated = parse(&["--listen", "/ip6/::/udp/4001/quic-v1", "--listen", quic]).unwrap();
    repeated.validate().unwrap();
    assert_eq!(repeated.listen.len(), 2);
}

#[test]
fn comma_separated_values_split_for_the_list_flags() {
    let config = parse(&["--listen", "/ip4/127.0.0.1/tcp/1,/ip4/127.0.0.1/tcp/2"]).unwrap();
    assert_eq!(config.listen.len(), 2);
}

#[test]
fn a_peer_goes_through_parse_peer_addr_and_keeps_its_peer_id() {
    let id = PeerId::random();
    let text = format!("/ip4/10.0.0.1/udp/4001/quic-v1/p2p/{id}");
    let config = parse(&["--peer", &text]).unwrap();
    assert_eq!(config.peers, [parse_peer_addr(&text).unwrap()]);
    assert_eq!(config.peers[0].peer_id, id);
    for refused in ["/ip4/10.0.0.1/tcp/1", "not-an-address", ""] {
        assert!(parse(&["--peer", refused]).is_err(), "{refused:?}");
    }
}

#[test]
fn the_parser_refuses_what_a_value_parser_refuses() {
    use clap::error::ErrorKind::{InvalidValue, UnknownArgument, ValueValidation};
    for extra in [
        &["--max-total-bytes", "soon"][..],
        &["--max-total-bytes", "-1"],
        &["--max-total-bytes", "18446744073709551616"],
        &["--max-blobs-per-mailbox", "4294967296"],
        &["--max-challenges", "-1"],
        &["--ipv4-prefix-bits", "256"],
        &["--ipv6-prefix-bits", "x"],
        &["--max-mailboxes", "-1"],
        &["--max-identities", "x"],
        &["--intro-budget-bytes", "x"],
        &["--put-replay-window-secs", "x"],
        &["--listen", "not-an-address"],
        &["--requests-per-second", "0"],
        &["--request-burst", "0"],
    ] {
        let kind = refusal(extra);
        // A value with a leading dash reads as a flag, so `-1` is an unknown one.
        assert!(
            matches!(kind, InvalidValue | UnknownArgument | ValueValidation),
            "{extra:?}: {kind:?}"
        );
    }
}

#[test]
fn a_single_valued_flag_given_twice_is_refused() {
    use clap::error::ErrorKind::ArgumentConflict;
    for extra in [
        &["--data-dir", "a", "--data-dir", "b"][..],
        &["--max-total-bytes", "1", "--max-total-bytes", "2"],
        &["--max-mailboxes", "1", "--max-mailboxes", "2"],
    ] {
        assert_eq!(refusal(extra), ArgumentConflict, "{extra:?}");
    }
}

#[test]
fn a_switch_given_a_value_and_an_unknown_flag_are_refused() {
    assert!(parse(&["--allow-new-identities=maybe"]).is_err());
    for extra in [&["--replicate"][..], &["--linking-unknown-flag", "1"]] {
        assert_eq!(
            refusal(extra),
            clap::error::ErrorKind::UnknownArgument,
            "{extra:?}"
        );
    }
    assert!(parse(&["unknown-command"]).is_err());
}

#[test]
fn the_non_zero_rates_hold_non_zero_values() {
    let config = parse(&["--requests-per-second", "7", "--request-burst", "9"]).unwrap();
    assert_eq!(config.requests_per_second.get(), 7);
    assert_eq!(config.request_burst.get(), 9);
}

#[test]
fn the_parked_total_defaults_to_65536() {
    // The recorded default is 65536 (ADR 0021 section 2.0).
    let config = parse(&[]).unwrap();
    assert_eq!(config.max_parked_request_buckets, 65_536);
    assert_eq!(config.parking_limits().total, 65_536);
}

#[test]
fn the_parked_total_is_set_by_its_flag_and_env() {
    let config = parse(&["--max-parked-request-buckets", "70000"]).unwrap();
    assert_eq!(config.max_parked_request_buckets, 70_000);
    // A unit test cannot set a variable: the binding is read from the
    // definition, and `tests/integration/node_surface.rs` runs the binary with
    // the variable set.
    let command = <Config as clap::CommandFactory>::command();
    let argument = command
        .get_arguments()
        .find(|argument| argument.get_id() == "max_parked_request_buckets")
        .unwrap();
    assert_eq!(argument.get_long(), Some("max-parked-request-buckets"));
    assert_eq!(
        argument
            .get_env()
            .map(|name| name.to_string_lossy().into_owned()),
        Some("PIGEON_MAX_PARKED_REQUEST_BUCKETS".to_owned())
    );
}

#[test]
fn a_parked_total_the_parser_cannot_read_is_refused() {
    for value in ["4294967296", "many"] {
        let kind = refusal(&["--max-parked-request-buckets", value]);
        assert!(
            matches!(
                kind,
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation
            ),
            "{value}: {kind:?}"
        );
    }
}
