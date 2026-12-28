// SPDX-License-Identifier: AGPL-3.0-only
//! The arguments of what the node serves and how: addresses, peers, the data
//! directory, the storage quota, the timeouts, the read challenges and the
//! limits of connections and requests.

use std::{num::NonZeroU32, path::PathBuf, sync::LazyLock};

use clap::{Arg, ArgAction, ValueHint, value_parser};
use libp2p::Multiaddr;

use super::super::{DEFAULT_MAX_TOTAL_BYTES, builder::option, id, parse_peer_addr};

static DEFAULT_TOTAL_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_MAX_TOTAL_BYTES.to_string());

/// The arguments from `--listen` to `--request-burst`, in the order of the help.
pub(super) fn arguments() -> Vec<Arg> {
    let mut arguments = Vec::new();
    arguments.extend(address_arguments());
    arguments.extend(storage_arguments());
    arguments.extend(challenge_arguments());
    arguments.extend(connection_arguments());
    arguments.extend(handshake_arguments());
    arguments.extend(quic_arguments());
    arguments.extend(ipv6_arguments());
    arguments.extend(source_arguments());
    arguments.extend(rate_arguments());
    arguments
}

/// Where the node listens, whom it joins, where it keeps its data and the file
/// of the key that seals its secrets.
fn address_arguments() -> [Arg; 4] {
    [
        option(
            id::LISTEN,
            "listen",
            "LISTEN",
            "PIGEON_LISTEN",
            "Address to listen on (repeatable, or comma-separated in the env var)",
        )
        .action(ArgAction::Append)
        .value_delimiter(',')
        .value_parser(value_parser!(Multiaddr))
        // TCP only: nothing in the node bounds what QUIC handshakes from real addresses cost it, so
        // an owner turns the listener on knowingly (threat model section 2.9,
        // "Residual, QUIC listener turned on by its owner").
        .default_values(["/ip4/0.0.0.0/tcp/0"]),
        option(
            id::PEERS,
            "peer",
            "PEERS",
            "PIGEON_PEERS",
            "Peer to join, as `/.../p2p/<peer-id>` (repeatable, or comma-separated)",
        )
        .action(ArgAction::Append)
        .value_delimiter(',')
        .value_parser(parse_peer_addr),
        option(
            id::DATA_DIR,
            "data-dir",
            "DATA_DIR",
            "PIGEON_DATA_DIR",
            "Directory for the mailbox database and the status file `health` reads",
        )
        .value_parser(value_parser!(PathBuf))
        .value_hint(ValueHint::AnyPath)
        .global(true)
        .default_value("data"),
        // A path and nothing else: no key, no key encoding (ADR 0031 section
        // 5.4). No default: a relative default could name a file beside the
        // data directory, and the node never invents a path for a secret.
        option(
            id::OPERATOR_KEY_FILE,
            "operator-key-file",
            "OPERATOR_KEY_FILE",
            "PIGEON_OPERATOR_KEY_FILE",
            "File of the operator key (32 raw bytes, owner-only, outside the data directory, made \
             by `operator-key create`) that seals the secrets of the node (ADR 0031 section 5.1). \
             A path, never the key; required to serve",
        )
        .value_parser(value_parser!(PathBuf))
        .value_hint(ValueHint::AnyPath)
        .global(true),
    ]
}

/// The storage quota and the timeouts.
fn storage_arguments() -> [Arg; 5] {
    [
        option(
            id::MAX_TOTAL_BYTES,
            "max-total-bytes",
            "MAX_TOTAL_BYTES",
            "PIGEON_MAX_TOTAL_BYTES",
            "Quota: most blob bytes the node stores in total",
        )
        .value_parser(value_parser!(u64))
        .default_value(DEFAULT_TOTAL_TEXT.as_str()),
        option(
            id::MAX_BLOBS_PER_MAILBOX,
            "max-blobs-per-mailbox",
            "MAX_BLOBS_PER_MAILBOX",
            "PIGEON_MAX_BLOBS_PER_MAILBOX",
            "Quota: most blobs in one mailbox",
        )
        .value_parser(value_parser!(u32))
        .default_value("10000"),
        option(
            id::REDIAL_SECS,
            "redial-secs",
            "REDIAL_SECS",
            "PIGEON_REDIAL_SECS",
            "Seconds between attempts to reconnect to `--peer`s that are down",
        )
        .value_parser(value_parser!(u64))
        .default_value("5"),
        option(
            id::REQUEST_TIMEOUT_SECS,
            "request-timeout-secs",
            "REQUEST_TIMEOUT_SECS",
            "PIGEON_REQUEST_TIMEOUT_SECS",
            "Seconds one mailbox request (up to a 256 KiB blob) may take, 1 to 120 (ADR 0021 \
             section 2.14): the request holds and both read-budget holds last as \
             long as this timeout",
        )
        .value_parser(value_parser!(u64))
        .default_value("30"),
        option(
            id::IDLE_TIMEOUT_SECS,
            "idle-timeout-secs",
            "IDLE_TIMEOUT_SECS",
            "PIGEON_IDLE_TIMEOUT_SECS",
            "Seconds an idle connection is kept before it is closed",
        )
        .value_parser(value_parser!(u64))
        .default_value("60"),
    ]
}

/// The read challenges (ADR 0021 section 2.0).
fn challenge_arguments() -> [Arg; 4] {
    [
        option(
            id::CHALLENGE_TTL_SECS,
            "challenge-ttl-secs",
            "CHALLENGE_TTL_SECS",
            "PIGEON_CHALLENGE_TTL_SECS",
            "Seconds a read challenge stays valid after the node issues it. At most 300 (ADR \
             0021 section 2.0). A value that overflows the system clock \
             range \
             stops the node at startup",
        )
        .value_parser(value_parser!(u64))
        .default_value("30"),
        option(
            id::MAX_CHALLENGES,
            "max-challenges",
            "MAX_CHALLENGES",
            "PIGEON_MAX_CHALLENGES",
            "Most read challenges open at once over all peers. At the limit the oldest \
             challenge of the source prefix that holds the most is dropped (fair share), so \
             only a flood from about this many distinct source prefixes within one time to \
             live can make another reader ask again (see `crate::challenge`). At most 262144 \
             (ADR 0021 section 2.0)",
        )
        .value_parser(value_parser!(usize))
        .default_value("65536"),
        option(
            id::MAX_CHALLENGES_PER_PEER,
            "max-challenges-per-peer",
            "MAX_CHALLENGES_PER_PEER",
            "PIGEON_MAX_CHALLENGES_PER_PEER",
            "Most read challenges open at once for one peer; beyond it that peer's own oldest \
             is dropped. A backstop next to the per-prefix limit. Must not exceed \
             `--max-challenges`",
        )
        .value_parser(value_parser!(usize))
        .default_value("16"),
        option(
            id::MAX_CHALLENGES_PER_PREFIX,
            "max-challenges-per-prefix",
            "MAX_CHALLENGES_PER_PREFIX",
            "PIGEON_MAX_CHALLENGES_PER_PREFIX",
            "Most read challenges open at once for one source prefix (ADR 0021 section 2.0): \
             beyond it the oldest challenge of that prefix is dropped, whatever the peer ids \
             that hold them. At least 1, at most `--max-challenges`",
        )
        .value_parser(value_parser!(usize))
        .default_value("16"),
    ]
}

/// The limits of incoming connections (ADR 0021 section 2.0).
fn connection_arguments() -> [Arg; 5] {
    [
        option(
            id::MAX_INCOMING_CONNECTIONS,
            "max-incoming-connections",
            "MAX_INCOMING_CONNECTIONS",
            "PIGEON_MAX_INCOMING_CONNECTIONS",
            "Most established incoming connections over all sources \
             (default 118, ADR 0021 section 2.0). Over it a new connection \
             is refused before any stream exists",
        )
        .value_parser(value_parser!(u32))
        .default_value("118"),
        option(
            id::MAX_PARKED_REQUEST_BUCKETS,
            "max-parked-request-buckets",
            "MAX_PARKED_REQUEST_BUCKETS",
            "PIGEON_MAX_PARKED_REQUEST_BUCKETS",
            "Most request buckets of closed connections kept over all source prefixes (ADR 0021 \
             section 2.0). At least `--max-incoming-connections`, \
             at most \
             262144: raise this flag when you raise that one past 65536. When the store is full \
             a source prefix with no kept bucket starts empty and earns requests at the request \
             rate",
        )
        .value_parser(value_parser!(u32))
        .default_value("65536"),
        option(
            id::MAX_PENDING_INCOMING,
            "max-pending-incoming",
            "MAX_PENDING_INCOMING",
            "PIGEON_MAX_PENDING_INCOMING",
            "Most incoming TCP connections still in their handshake over all sources (ADR 0021 \
             section 2.0)",
        )
        .value_parser(value_parser!(u32))
        .default_value("128"),
        option(
            id::MAX_CONNECTIONS_PER_PEER,
            "max-connections-per-peer",
            "MAX_CONNECTIONS_PER_PEER",
            "PIGEON_MAX_CONNECTIONS_PER_PEER",
            "Most established connections to one peer, in both directions (ADR 0021 section 2.0). \
             Must not exceed `--max-incoming-connections`",
        )
        .value_parser(value_parser!(u32))
        .default_value("4"),
        option(
            id::MAX_INCOMING_PER_PREFIX,
            "max-incoming-per-prefix",
            "MAX_INCOMING_PER_PREFIX",
            "PIGEON_MAX_INCOMING_PER_PREFIX",
            "Most incoming connections from one source prefix: TCP from its first packet, QUIC \
             once its handshake is done (ADR 0021 section 2.0). Must not exceed \
             `--max-incoming-connections`",
        )
        .value_parser(value_parser!(u32))
        .default_value("16"),
    ]
}

/// The handshake pool and the reserve for the configured peers (ADR 0021 section 2.0).
fn handshake_arguments() -> [Arg; 3] {
    [
        option(
            id::MAX_PENDING_PER_PREFIX,
            "max-pending-per-prefix",
            "MAX_PENDING_PER_PREFIX",
            "PIGEON_MAX_PENDING_PER_PREFIX",
            "Most incoming connections still in their handshake from one source prefix, \
             for TCP and for QUIC each (ADR 0021 section 2.0): a share of \
             `--max-pending-incoming` that keeps fewer than 8 prefixes from holding it. 1 to the \
             largest value that is at most `--max-incoming-per-prefix` and has 8 times it below \
             `--max-pending-incoming` (15 at the defaults)",
        )
        .value_parser(value_parser!(u32))
        .default_value("8"),
        option(
            id::PEER_RESERVED_SLOTS,
            "peer-reserved-slots",
            "PEER_RESERVED_SLOTS",
            "PIGEON_PEER_RESERVED_SLOTS",
            "Established incoming slots held back for the nodes of the `--peer` list (ADR 0021 \
             section 2.0), by the peer id that the handshake authenticated: other peers are \
             admitted only while they hold fewer than `--max-incoming-connections` less the \
             reserve, which is this value or the number of distinct peers in `--peer` when \
             that is fewer. 0 to `--max-incoming-per-prefix` less 1",
        )
        .value_parser(value_parser!(u32))
        .default_value("15"),
        option(
            id::HANDSHAKE_TIMEOUT_SECS,
            "handshake-timeout-secs",
            "HANDSHAKE_TIMEOUT_SECS",
            "PIGEON_HANDSHAKE_TIMEOUT_SECS",
            "Seconds a connection may stay in its handshake, one value for TCP and QUIC (ADR \
             0021 section 2.0): the time a silent connection holds a handshake slot. \
             2 to 10",
        )
        .value_parser(value_parser!(u32))
        .default_value("5"),
    ]
}

/// The handshake slots of QUIC and the attempts that wait for them (ADR 0021
/// section 2.0).
fn quic_arguments() -> [Arg; 2] {
    [
        option(
            id::MAX_PENDING_QUIC_INCOMING,
            "max-pending-quic-incoming",
            "MAX_PENDING_QUIC_INCOMING",
            "PIGEON_MAX_PENDING_QUIC_INCOMING",
            "Most incoming QUIC connections still in their handshake over all sources (ADR 0021 \
             section 2.0): slots of their own, so a flood of QUIC opening packets takes none of \
             `--max-pending-incoming`. Above 8 times `--max-pending-per-prefix` and 8 times \
             `--max-pending-per-ipv6-48`, at least `--max-pending-per-ipv6-32`, at most 4096",
        )
        .value_parser(value_parser!(u32))
        .default_value("256"),
        option(
            id::MAX_WAITING_QUIC_INCOMING,
            "max-waiting-quic-incoming",
            "MAX_WAITING_QUIC_INCOMING",
            "PIGEON_MAX_WAITING_QUIC_INCOMING",
            "Most QUIC connection attempts that wait for the node to accept them (ADR 0021 \
             section 2.0). The transport drops an attempt beyond it with no answer, before any \
             key exchange. 1 to 4096",
        )
        .value_parser(value_parser!(u32))
        .default_value("256"),
    ]
}

/// The caps of one IPv6 `/48` and one IPv6 `/32` (ADR 0021 section 2.0): a share of
/// the handshake pool and a share of all incoming connections for each.
fn ipv6_arguments() -> [Arg; 4] {
    [
        option(
            id::MAX_PENDING_PER_IPV6_48,
            "max-pending-per-ipv6-48",
            "MAX_PENDING_PER_IPV6_48",
            "PIGEON_MAX_PENDING_PER_IPV6_48",
            "Most incoming connections still in their handshake from one IPv6 /48, for TCP \
             and for QUIC each (ADR 0021 section 2.0). From `--max-pending-per-prefix` to the \
             least of `--max-pending-per-ipv6-32`, `--max-incoming-per-ipv6-48` and the largest \
             value that has 8 times it below `--max-pending-incoming` (15 at the defaults)",
        )
        .value_parser(value_parser!(u32))
        .default_value("8"),
        option(
            id::MAX_INCOMING_PER_IPV6_48,
            "max-incoming-per-ipv6-48",
            "MAX_INCOMING_PER_IPV6_48",
            "PIGEON_MAX_INCOMING_PER_IPV6_48",
            "Most incoming connections from one IPv6 /48: TCP from its first packet, QUIC \
             once its handshake is done (ADR 0021 section 2.0). From \
             `--max-incoming-per-prefix` to `--max-incoming-per-ipv6-32`",
        )
        .value_parser(value_parser!(u32))
        .default_value("16"),
        option(
            id::MAX_PENDING_PER_IPV6_32,
            "max-pending-per-ipv6-32",
            "MAX_PENDING_PER_IPV6_32",
            "PIGEON_MAX_PENDING_PER_IPV6_32",
            "Most incoming connections still in their handshake from one IPv6 /32, for TCP \
             and for QUIC each (ADR 0021 section 2.0). From `--max-pending-per-prefix` to the \
             least of `--max-pending-incoming` and `--max-incoming-per-ipv6-32`",
        )
        .value_parser(value_parser!(u32))
        .default_value("32"),
        option(
            id::MAX_INCOMING_PER_IPV6_32,
            "max-incoming-per-ipv6-32",
            "MAX_INCOMING_PER_IPV6_32",
            "PIGEON_MAX_INCOMING_PER_IPV6_32",
            "Most incoming connections from one IPv6 /32: TCP from its first packet, QUIC \
             once its handshake is done (ADR 0021 section 2.0). From \
             `--max-incoming-per-prefix` to `--max-incoming-connections`",
        )
        .value_parser(value_parser!(u32))
        .default_value("64"),
    ]
}

/// The streams of one connection and the size of a source prefix (ADR 0021 section 2.0).
fn source_arguments() -> [Arg; 3] {
    [
        option(
            id::MAX_STREAMS_PER_CONNECTION,
            "max-streams-per-connection",
            "MAX_STREAMS_PER_CONNECTION",
            "PIGEON_MAX_STREAMS_PER_CONNECTION",
            "Most request streams one connection may hold open at once, for each of the two \
             protocols (mailbox and directory) separately, 1 to 99; default 4 (ADR 0021 section \
             2.0). A stream over it is dropped before its request is \
             read. The cap bounds concurrent streams, not memory",
        )
        .value_parser(value_parser!(u32))
        .default_value("4"),
        option(
            id::IPV4_PREFIX_BITS,
            "ipv4-prefix-bits",
            "IPV4_PREFIX_BITS",
            "PIGEON_IPV4_PREFIX_BITS",
            "Bits of an IPv4 address that form its source prefix, 1 to 32: 32 is the exact \
             address (ADR 0021 section 2.0)",
        )
        .value_parser(value_parser!(u8))
        .default_value("32"),
        option(
            id::IPV6_PREFIX_BITS,
            "ipv6-prefix-bits",
            "IPV6_PREFIX_BITS",
            "PIGEON_IPV6_PREFIX_BITS",
            "Bits of an IPv6 address that form its source prefix, 1 to 128 (ADR 0021 section \
             2.0: 56, \
             the size of a residential allocation)",
        )
        .value_parser(value_parser!(u8))
        .default_value("56"),
    ]
}

/// The request rate of one connection.
fn rate_arguments() -> [Arg; 2] {
    [
        option(
            id::REQUESTS_PER_SECOND,
            "requests-per-second",
            "REQUESTS_PER_SECOND",
            "PIGEON_REQUESTS_PER_SECOND",
            "Mailbox requests per second one connection may sustain \
             (ADR 0021 section 2.0). A request over the rate is dropped unanswered",
        )
        .value_parser(value_parser!(NonZeroU32))
        .default_value("10"),
        option(
            id::REQUEST_BURST,
            "request-burst",
            "REQUEST_BURST",
            "PIGEON_REQUEST_BURST",
            "Mailbox requests one connection may send at once after being idle (ADR 0021 section \
             2.0)",
        )
        .value_parser(value_parser!(NonZeroU32))
        .default_value("20"),
    ]
}
