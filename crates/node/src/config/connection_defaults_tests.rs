// SPDX-License-Identifier: AGPL-3.0-only
//! The defaults of the connection and stream limits and the range of
//! `--request-timeout-secs`, sized so that the admitted worst case fits a 2 GiB
//! host (transport receive windows: ADR 0021 section 2.14, threat model
//! section 2.9).

use std::time::Duration;

use clap::Parser as _;
use pigeon_net::transport::{STREAM_CREDIT_BYTES, transport_stream_limit};

use super::Config;

/// The most bytes one stream of the vendored `yamux` holds, `H = 3W + 14 880`
/// with `W` the 256 KiB stream credit (`vendor/yamux/PIGEON-PATCH.md`).
const HELD_PER_STREAM_AT_MOST: u64 = 3 * STREAM_CREDIT_BYTES as u64 + 14_880;

/// The longest data frame body the vendored `yamux` reads into one buffer
/// before it checks the stream window, one per connection
/// (`MAX_FRAME_BODY_LEN` of `vendor/yamux/src/frame/io.rs`, 1 MiB).
const FRAME_BODY_AT_MOST: u64 = 1024 * 1024;

/// A node started without flags, after the checks of the start.
fn defaults() -> Config {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    config.validate().unwrap();
    config
}

/// A node started with `--request-timeout-secs seconds`, before the checks of
/// the start.
fn with_request_timeout(seconds: &str) -> Config {
    Config::try_parse_from(["pigeon-node", "--request-timeout-secs", seconds]).unwrap()
}

#[test]
fn the_stream_cap_defaults_to_four_per_protocol() {
    let config = defaults();
    assert_eq!(config.max_streams_per_connection, 4);
    assert_eq!(config.streams_per_connection_cap(), 4);
}

#[test]
fn a_connection_holds_at_most_thirteen_streams_at_the_default_cap() {
    // V = 2 x 4 + 4 + 1: both request protocols at their cap, the four
    // `identify` streams and the one notify stream (ADR 0036 rule 5).
    let config = defaults();
    assert_eq!(
        transport_stream_limit(config.streams_per_connection_cap()),
        13
    );
}

#[test]
fn the_incoming_connection_total_defaults_to_118() {
    let config = defaults();
    assert_eq!(config.max_incoming_connections, 118);
    assert_eq!(config.gate_limits().unwrap().max_established_incoming, 118);
}

#[test]
fn the_streams_the_defaults_admit_do_not_exceed_those_of_128_connections_at_12() {
    // ADR 0036 section 3.4: the notify stream adds one to V, and 10 fewer
    // connections keep the term where it was, 1 534 streams against 1 536.
    let config = defaults();
    let streams =
        u64::try_from(transport_stream_limit(config.streams_per_connection_cap())).unwrap();
    let total = u64::from(config.max_incoming_connections) * streams;
    assert_eq!(total, 1_534);
    assert!(total <= 128 * 12);
}

#[test]
fn the_handshake_slots_take_sixteen_source_prefixes_and_the_established_slots_eight() {
    // Threat model 2.9: at the defaults 16 IPv4 addresses, each at its pending
    // share of 8, fill the 128 handshake slots (it was 8 addresses at 16), and 8
    // addresses at the share of 16 hold the 118 established slots (7 x 16 = 112
    // do not).
    let gate = defaults().gate_limits().unwrap();
    let established_prefixes = gate
        .max_established_incoming
        .div_ceil(gate.max_incoming_per_prefix);
    let handshake_prefixes = gate.max_pending_incoming / gate.max_pending_per_prefix;
    assert_eq!((established_prefixes, handshake_prefixes), (8, 16));
}

#[test]
fn the_ipv6_levels_at_the_defaults_take_16_48s_in_4_32s_and_8_48s_in_2_32s() {
    // Computed from the defaults (threat model 2.9). The handshake pool of 128 is
    // filled by 16 /48s (8 each) when they sit in at least 4 /32s (32 each); the 103
    // established slots left for strangers by the reserve of 15 are held by 7 /48s
    // (16 each) in at least 2 /32s (64 each).
    let gate = defaults().gate_limits().unwrap();
    let strangers = gate.max_established_incoming - gate.peer_reserved_slots;
    assert_eq!(strangers, 103);
    assert_eq!(
        (
            gate.max_pending_incoming
                .div_ceil(gate.max_pending_per_ipv6_48),
            gate.max_pending_incoming
                .div_ceil(gate.max_pending_per_ipv6_32),
            strangers.div_ceil(gate.max_incoming_per_ipv6_48),
            strangers.div_ceil(gate.max_incoming_per_ipv6_32),
        ),
        (16, 4, 7, 2)
    );
}

#[test]
fn locking_out_one_ipv6_32_takes_4_48s_at_either_stage_at_the_defaults() {
    let gate = defaults().gate_limits().unwrap();
    assert_eq!(
        gate.max_incoming_per_ipv6_32 / gate.max_incoming_per_ipv6_48,
        4
    );
    assert_eq!(
        gate.max_pending_per_ipv6_32 / gate.max_pending_per_ipv6_48,
        4
    );
}

#[test]
fn the_transport_window_term_at_the_defaults_is_1_229_212_608_bytes() {
    // ADR 0021 2.14, computed: connections x V x H = 118 x 13 x 801 312 bytes,
    // 1.14 GiB, under the 2 GiB host the defaults are sized for and 1 603 584
    // bytes below the 128 x 12 of before the notify stream.
    let config = defaults();
    let streams = transport_stream_limit(config.streams_per_connection_cap());
    let window_term = u64::from(config.max_incoming_connections)
        * u64::try_from(streams).unwrap()
        * HELD_PER_STREAM_AT_MOST;
    assert_eq!(window_term, 1_229_212_608);
}

#[test]
fn the_frame_body_term_at_the_defaults_is_123_731_968_bytes() {
    // ADR 0021 2.14, computed: connections x 1 MiB, the body buffer of one
    // frame per connection beside its windows; 118 MiB inside the 2 GiB host.
    let config = defaults();
    let frame_body_term = u64::from(config.max_incoming_connections) * FRAME_BODY_AT_MOST;
    assert_eq!(frame_body_term, 123_731_968);
}

#[test]
fn a_request_timeout_of_one_or_of_120_seconds_is_accepted() {
    for seconds in [1, 120] {
        let config = with_request_timeout(&seconds.to_string());
        config.validate().unwrap();
        assert_eq!(config.request_timeout(), Duration::from_secs(seconds));
    }
}

#[test]
fn a_request_timeout_above_120_seconds_is_refused_naming_its_flag_and_bound() {
    // The request holds and both read-budget holds last as long as this
    // timeout (threat model 2.9): the start refuses every value over 120, up to
    // the largest `u64`.
    for seconds in ["121", "3600", "18446744073709551615"] {
        let verdict = with_request_timeout(seconds).validate();
        assert!(
            verdict
                .as_ref()
                .is_err_and(|err| err.contains("--request-timeout-secs") && err.contains("120")),
            "{seconds}: {verdict:?}"
        );
    }
}
