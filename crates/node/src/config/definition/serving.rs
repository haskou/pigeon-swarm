// SPDX-License-Identifier: AGPL-3.0-only
//! The arguments of what the node serves and how: addresses, peers, the data
//! directory, the storage quota, the timeouts, the read challenges and the
//! limits of connections and requests.

use std::{num::NonZeroU32, path::PathBuf};

use clap::{Arg, ArgAction, ValueHint, value_parser};
use libp2p::Multiaddr;

use super::super::{builder::option, id, parse_peer_addr};

/// The arguments from `--listen` to `--request-burst`, in the order of the help.
pub(super) fn arguments() -> Vec<Arg> {
    let mut arguments = Vec::new();
    arguments.extend(address_arguments());
    arguments.extend(storage_arguments());
    arguments.extend(challenge_arguments());
    arguments.extend(connection_arguments());
    arguments.extend(rate_arguments());
    arguments
}

/// Where the node listens, whom it joins and where it keeps its data.
fn address_arguments() -> [Arg; 3] {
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
        // TCP only: a QUIC listener costs an ECDHE and a signature per spoofed
        // Initial before any limit, so an owner turns it on knowingly (spec
        // section 4.5, "Residual, QUIC listener turned on by its owner").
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
        .default_value("1073741824"),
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
            "Seconds one mailbox request (up to a 256 KiB blob) may take, 1 to 120 (security-lead \
             pick 2026-11-22, spec §4.5): the request holds and both read-budget holds last as \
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

/// The read challenges (spec section 4.5).
fn challenge_arguments() -> [Arg; 3] {
    [
        option(
            id::CHALLENGE_TTL_SECS,
            "challenge-ttl-secs",
            "CHALLENGE_TTL_SECS",
            "PIGEON_CHALLENGE_TTL_SECS",
            "Seconds a read challenge stays valid after the node issues it. At most 300 (user \
             decision 2026-10-22, spec §4.5). A value that overflows the system clock range \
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
             challenge of the peer that holds the most is dropped (fair share), so only a \
             flood from about this many distinct peer ids within one time to live can make \
             another reader ask again (see `crate::challenge`, PS-128). At most 262144 (user \
             decision 2026-10-22, spec §4.5)",
        )
        .value_parser(value_parser!(usize))
        .default_value("65536"),
        option(
            id::MAX_CHALLENGES_PER_PEER,
            "max-challenges-per-peer",
            "MAX_CHALLENGES_PER_PEER",
            "PIGEON_MAX_CHALLENGES_PER_PEER",
            "Most read challenges open at once for one peer; beyond it that peer's own oldest \
             is dropped. Must not exceed `--max-challenges`",
        )
        .value_parser(value_parser!(usize))
        .default_value("16"),
    ]
}

/// The limits of incoming connections (user decision 2026-10-23, spec section 4.5).
fn connection_arguments() -> [Arg; 8] {
    [
        option(
            id::MAX_INCOMING_CONNECTIONS,
            "max-incoming-connections",
            "MAX_INCOMING_CONNECTIONS",
            "PIGEON_MAX_INCOMING_CONNECTIONS",
            "Most established incoming connections over all sources (user decision 2026-10-23, \
             default 128 by security-lead pick 2026-11-22, spec §4.5). Over it a new connection \
             is refused before any stream exists",
        )
        .value_parser(value_parser!(u32))
        .default_value("128"),
        option(
            id::MAX_PARKED_REQUEST_BUCKETS,
            "max-parked-request-buckets",
            "MAX_PARKED_REQUEST_BUCKETS",
            "PIGEON_MAX_PARKED_REQUEST_BUCKETS",
            "Most request buckets of closed connections kept over all source prefixes (user \
             decision 2026-11-04, spec §4.5). At least `--max-incoming-connections`, at most \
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
            "Most incoming connections still in their handshake over all sources (user \
             decision 2026-10-23, spec §4.5)",
        )
        .value_parser(value_parser!(u32))
        .default_value("128"),
        option(
            id::MAX_CONNECTIONS_PER_PEER,
            "max-connections-per-peer",
            "MAX_CONNECTIONS_PER_PEER",
            "PIGEON_MAX_CONNECTIONS_PER_PEER",
            "Most established connections to one peer, in both directions (user decision \
             2026-10-23, spec §4.5). Must not exceed `--max-incoming-connections`",
        )
        .value_parser(value_parser!(u32))
        .default_value("4"),
        option(
            id::MAX_INCOMING_PER_PREFIX,
            "max-incoming-per-prefix",
            "MAX_INCOMING_PER_PREFIX",
            "PIGEON_MAX_INCOMING_PER_PREFIX",
            "Most incoming connections, pending and established, from one source prefix (user \
             decision 2026-10-23, spec §4.5). Must not exceed `--max-incoming-connections`",
        )
        .value_parser(value_parser!(u32))
        .default_value("16"),
        option(
            id::MAX_STREAMS_PER_CONNECTION,
            "max-streams-per-connection",
            "MAX_STREAMS_PER_CONNECTION",
            "PIGEON_MAX_STREAMS_PER_CONNECTION",
            "Most request streams one connection may hold open at once, for each of the two \
             protocols (mailbox and directory) separately, 1 to 99; default 4 (security-lead \
             pick 2026-11-22, spec §4.5). A stream over it is dropped before its request is \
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
             address (user decision 2026-10-23, spec §4.5)",
        )
        .value_parser(value_parser!(u8))
        .default_value("32"),
        option(
            id::IPV6_PREFIX_BITS,
            "ipv6-prefix-bits",
            "IPV6_PREFIX_BITS",
            "PIGEON_IPV6_PREFIX_BITS",
            "Bits of an IPv6 address that form its source prefix, 1 to 128 (user decision \
             2026-10-23, spec §4.5: 56, the size of a residential allocation)",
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
            "Mailbox requests per second one connection may sustain (user decision 2026-10-23, \
             spec §4.5). A request over the rate is dropped unanswered",
        )
        .value_parser(value_parser!(NonZeroU32))
        .default_value("10"),
        option(
            id::REQUEST_BURST,
            "request-burst",
            "REQUEST_BURST",
            "PIGEON_REQUEST_BURST",
            "Mailbox requests one connection may send at once after being idle (user decision \
             2026-10-23, spec §4.5)",
        )
        .value_parser(value_parser!(NonZeroU32))
        .default_value("20"),
    ]
}
