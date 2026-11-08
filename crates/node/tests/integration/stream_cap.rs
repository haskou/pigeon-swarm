// SPDX-License-Identifier: AGPL-3.0-only
//! The cap on inbound request-response streams per connection (spec 4.5,
//! "Streams per connection"): one value per protocol behaviour, so
//! `/pigeon/mailbox/1` and `/pigeon/directory/0` each hold at most
//! `--max-streams-per-connection` streams of a connection (default 16) and a
//! stream over it is dropped before any request is read.
//!
//! The attacker is a client that opens streams and never finishes the request:
//! its codec (`common::stall`) writes one byte every 100 ms and never ends the request. A stream
//! the node holds keeps accepting those bytes; a stream the node drops makes
//! the next write fail, which the client reports as an outbound failure.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use libp2p::{
    PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    noise,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use pigeon_net::{directory::codec::protocol as directory_protocol, mailbox_v1::protocol};

use crate::common::{WAIT, peer_of, served::serve_v1, stall::StallCodec};

/// How long the client watches for streams the node ends. A dropped stream is
/// reported in milliseconds on loopback; this is a margin, not a measurement.
const WATCH: Duration = Duration::from_secs(3);

/// The client: one behaviour per protocol, like the node.
#[derive(NetworkBehaviour)]
struct Stalling {
    mailbox: request_response::Behaviour<StallCodec>,
    directory: request_response::Behaviour<StallCodec>,
}

/// A client that may itself open far more streams than the node accepts: the
/// cap under test is the node's, never the client's.
fn stalling_client() -> Swarm<Stalling> {
    let config = || {
        request_response::Config::default()
            .with_max_concurrent_streams(99)
            .with_request_timeout(Duration::from_secs(300))
    };
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| Stalling {
            mailbox: request_response::Behaviour::new(
                [(protocol(), ProtocolSupport::Outbound)],
                config(),
            ),
            directory: request_response::Behaviour::new(
                [(directory_protocol(), ProtocolSupport::Outbound)],
                config(),
            ),
        })
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(120)))
        .build()
}

/// How many streams the node ended, per protocol.
#[derive(Debug, PartialEq, Eq)]
struct Ended {
    mailbox: usize,
    directory: usize,
}

/// Starts a node with `node_flags`, opens `streams` stalled requests on each
/// protocol over one connection and reports how many the node ended.
async fn open_stalled_streams(node_flags: &[&str], streams: usize) -> Ended {
    let mut flags = vec!["--request-timeout-secs", "300"];
    flags.extend_from_slice(node_flags);
    let node = serve_v1(&flags).await;
    let peer: PeerId = peer_of(&node.addr);
    let mut client = stalling_client();
    client.dial(node.addr.clone()).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } =
                client.select_next_some().await
                && peer_id == peer
            {
                return;
            }
        }
    })
    .await
    .expect("timed out connecting");
    for _ in 0..streams {
        client.behaviour_mut().mailbox.send_request(&peer, ());
        client.behaviour_mut().directory.send_request(&peer, ());
    }
    let mut ended = Ended {
        mailbox: 0,
        directory: 0,
    };
    let _ = tokio::time::timeout(WATCH, async {
        loop {
            match client.select_next_some().await {
                SwarmEvent::Behaviour(StallingEvent::Mailbox(
                    request_response::Event::OutboundFailure { .. },
                )) => ended.mailbox += 1,
                SwarmEvent::Behaviour(StallingEvent::Directory(
                    request_response::Event::OutboundFailure { .. },
                )) => ended.directory += 1,
                _ => {}
            }
        }
    })
    .await;
    ended
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_seventeenth_inbound_stream_of_a_connection_is_dropped_on_each_protocol() {
    // 17 streams on each protocol, the default cap of 16 each: the node ends
    // exactly the 17th of each and holds the other 32.
    assert_eq!(
        open_stalled_streams(&[], 17).await,
        Ended {
            mailbox: 1,
            directory: 1
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixteen_inbound_streams_on_each_protocol_are_all_held() {
    assert_eq!(
        open_stalled_streams(&[], 16).await,
        Ended {
            mailbox: 0,
            directory: 0
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flag_sets_the_stream_cap_of_both_protocols() {
    assert_eq!(
        open_stalled_streams(&["--max-streams-per-connection", "3"], 5).await,
        Ended {
            mailbox: 2,
            directory: 2
        }
    );
}
