// SPDX-License-Identifier: AGPL-3.0-only
//! A connection through a relay, as the node at its end sees it on real connections
//! (networks design section 4.3.5): what it carries, and what a hostile relay and a hostile
//! caller can cost the node. The relay of these tests has no limit, so each limit that
//! holds is one of the node.

use std::time::{Duration, Instant};

use libp2p::{
    core::muxing::SubstreamBox,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};
use pigeon_net::relayed::CircuitLimits;
use pigeon_proto::member_forwarding::PROTOCOL_NAME as PATHS;

use crate::{
    block_serving::BLOCKS,
    common::{
        WAIT,
        circuit::{FreeRelay, Guest, circuit, connect_over},
        proof_peer::{FAST_34, FAST_77, FAST_153, FAST_252, FastKey, assert_answered, negotiate},
        raw_streams::{RawClient, is_refused},
        relay_peer::RelayPeer,
    },
};

mod end_to_end;

const IDENTIFY: &str = "/ipfs/id/1.0.0";
const MAILBOX: &str = "/pigeon/mailbox/1";

/// Every protocol that a node serves on a direct connection, or knows of, and that a
/// connection through a relay never carries.
const NEVER_CARRIED: [&str; 8] = [
    MAILBOX,
    "/pigeon/directory/0",
    "/pigeon/mailbox-notify/1",
    "/pigeon/intro-notify/1",
    "/pigeon/block/1",
    "/libp2p/circuit/relay/0.2.0/hop",
    "/libp2p/circuit/relay/0.2.0/stop",
    "/pigeon/not-a-protocol/1",
];

/// The time that a node gives a connection to prove itself, some room for the host, and a
/// time that is clearly shorter than the first.
const DEADLINE: Duration = Duration::from_secs(5);
const ROOM: Duration = Duration::from_secs(3);
const WELL_BEFORE: Duration = Duration::from_secs(2);

/// More than any limit of these tests allows for.
const LONG_AND_LARGE: CircuitLimits = CircuitLimits {
    bytes: 1 << 20,
    life: Duration::from_secs(600),
};

/// A node at a relay without limits, and a proven caller at the same relay.
struct Meeting {
    guest: Guest,
    caller: RelayPeer,
    _relay: FreeRelay,
}

impl Meeting {
    async fn new(circuits: CircuitLimits) -> Self {
        let relay = FreeRelay::start(1, &FAST_34, false).await;
        let guest = Guest::at(&relay, circuits).await;
        let caller = RelayPeer::connect(&relay.address, &FAST_252).await;
        Self {
            guest,
            caller,
            _relay: relay,
        }
    }

    /// A new circuit to the node, before any handshake on it.
    async fn circuit(&self) -> Option<SubstreamBox> {
        circuit(&self.caller, self.guest.id).await
    }

    /// A connection of `key` to the node, if the node takes one.
    async fn connects_as(&self, key: &FastKey) -> Option<RawClient> {
        connect_over(self.circuit().await?, key).await
    }

    /// A connection to the node that proved nothing yet.
    async fn connects(&self) -> RawClient {
        let taken = self.connects_as(&FAST_153).await;
        taken.expect("the node took no connection")
    }
}

// ---- What a relayed connection carries ----

#[tokio::test]
async fn a_relayed_connection_that_proves_nothing_is_closed_at_the_deadline() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let mut silent = meeting.connects().await;
    let start = Instant::now();
    // The first stream of a client would keep a direct connection open.
    let mut asks_as_a_client = meeting.connects().await;
    let _request = negotiate(asks_as_a_client.open().await.unwrap(), MAILBOX).await;
    assert!(
        asks_as_a_client.closed_within(WELL_BEFORE).await,
        "a client stream kept the connection open past the deadline"
    );

    assert!(silent.closed_within(DEADLINE + ROOM).await);

    assert!(start.elapsed() > WELL_BEFORE, "it had its time");
}

#[tokio::test]
async fn a_proven_relayed_connection_answers_identify_and_refuses_every_other_protocol() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let client = meeting.connects().await;
    assert_answered(&client, &FAST_153).await;

    let mut told = Vec::new();
    if let Ok(mut stream) = negotiate(client.open().await.unwrap(), IDENTIFY).await {
        stream.read_to_end(&mut told).await.unwrap();
    }
    assert!(!told.is_empty(), "the node does not say who it is");

    let mut carried = Vec::new();
    for protocol in NEVER_CARRIED {
        let stream = client.open().await.unwrap();
        if !matches!(is_refused(stream, protocol).await, Ok(true)) {
            carried.push(protocol);
        }
    }
    assert_eq!(carried, [""; 0]);
}

/// The blocks of an object, and the paths that carry them for others: the node offers both to
/// the same peer on a direct connection.
#[tokio::test]
async fn what_carries_an_object_is_offered_on_a_direct_connection_alone() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let relayed = meeting.connects().await;
    let direct = RawClient::connect_tcp_as(&meeting.guest.address, &FAST_153.keypair()).await;
    for client in [&relayed, &direct] {
        assert_answered(client, &FAST_153).await;
    }

    for protocol in [BLOCKS, PATHS] {
        let refused = is_refused(relayed.open().await.unwrap(), protocol).await;
        assert_eq!(refused.ok(), Some(true), "{protocol} through the relay");
        let refused = is_refused(direct.open().await.unwrap(), protocol).await;
        assert_eq!(refused.ok(), Some(false), "control, {protocol}");
    }
}

/// The relay sees the first bytes, so another handshake would be its choice.
#[tokio::test]
async fn the_only_handshake_that_a_circuit_takes_is_tls() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;

    let refused = is_refused(meeting.circuit().await.unwrap(), "/noise").await;
    let taken = negotiate(meeting.circuit().await.unwrap(), "/tls/1.0.0").await;

    assert_eq!((refused.ok(), taken.is_ok()), (Some(true), true));
}

// ---- What it may cost ----

#[tokio::test]
async fn the_seventh_stream_ends_the_circuit_and_not_the_connection_to_the_relay() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let mut client = meeting.connects().await;
    let mut held = Vec::new();
    for _ in 0..6 {
        held.push(client.open_silent().await.unwrap());
    }
    assert!(
        !client.closed_within(Duration::from_millis(500)).await,
        "six streams are allowed"
    );

    held.extend(client.open_silent().await);

    assert!(
        client.closed_within(Duration::from_secs(1)).await,
        "seven streams are open"
    );
    assert_eq!(meeting.guest.seen().direct_ended, 0);
    let next = meeting.connects_as(&FAST_77).await;
    assert!(next.is_some(), "the reservation is still there");
}

#[tokio::test]
async fn a_relay_brings_two_connections_at_a_time_and_a_peer_has_one_of_them() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let first = meeting.connects().await;
    let mut same_peer = meeting.connects_as(&FAST_153).await;
    if let Some(client) = &mut same_peer {
        assert!(
            client.closed_within(Duration::from_secs(1)).await,
            "a second connection of one peer is open"
        );
    }
    assert!(meeting.guest.sees(WAIT, |seen| seen.circuits == 1).await);

    let second = meeting.connects_as(&FAST_77).await;
    assert!(second.is_some());
    let third = meeting.connects_as(&FAST_252).await;

    assert!(third.is_none(), "a third connection through one relay");
    assert_eq!(meeting.guest.seen().circuits, 2);
    drop((first, second));
}

#[tokio::test]
async fn a_relay_that_opens_circuits_without_a_pause_costs_eight_handshakes() {
    let meeting = Meeting::new(LONG_AND_LARGE).await;
    let start = Instant::now();
    let mut handshakes = 0_u64;
    for _ in 0..20 {
        // The answer to the proposal is the first work of the node for a circuit.
        if let Some(stream) = meeting.circuit().await
            && negotiate(stream, "/tls/1.0.0").await.is_ok()
        {
            handshakes += 1;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // One more for each five seconds.
    let most = 8 + start.elapsed().as_secs() / 5;
    assert!(
        (8..=most).contains(&handshakes),
        "{handshakes} handshakes, not 8 to {most}"
    );
}

#[tokio::test]
async fn a_circuit_ends_at_the_bytes_that_the_node_allows_whatever_the_relay_says() {
    const MOST: u64 = 24 * 1024;
    let meeting = Meeting::new(CircuitLimits {
        bytes: MOST,
        ..LONG_AND_LARGE
    })
    .await;
    let client = meeting.connects().await;
    assert_answered(&client, &FAST_153).await;
    assert!(meeting.guest.counted() < MOST, "the honest part fits");

    // Streams that wait for the name of a protocol take what they are sent.
    let mut stream = client.open().await.unwrap();
    let _ = stream.write_all(&vec![0x5a; 64 * 1024]).await;
    let _ = stream.flush().await;

    assert!(
        meeting
            .guest
            .sees(Duration::from_secs(2), |seen| seen.ended == 1)
            .await,
        "the circuit is open after {} bytes",
        meeting.guest.counted()
    );
    assert_eq!(meeting.guest.counted(), MOST);
    assert_eq!(meeting.guest.seen().direct_ended, 0);
}

#[tokio::test]
async fn a_circuit_ends_after_its_life_with_a_proven_peer_on_it() {
    let meeting = Meeting::new(CircuitLimits {
        life: Duration::from_secs(2),
        ..LONG_AND_LARGE
    })
    .await;
    let start = Instant::now();
    let mut client = meeting.connects().await;
    assert_answered(&client, &FAST_153).await;

    assert!(
        client.closed_within(Duration::from_secs(2) + ROOM).await,
        "the circuit outlives its life"
    );

    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_eq!(meeting.guest.seen().direct_ended, 0);
}
