// SPDX-License-Identifier: AGPL-3.0-only
//! The cap on inbound request-response streams per connection (spec 4.5,
//! "Streams per connection"): one value per protocol behaviour, so
//! `/pigeon/mailbox/1` and `/pigeon/directory/0` each hold at most
//! `--max-streams-per-connection` streams of a connection (default 4) and a
//! stream over it is dropped before any request is read.
//!
//! The attacker is a client that opens streams and never finishes the request:
//! its codec (`common::stall`) writes one byte every 100 ms and never ends the request. A stream
//! the node holds keeps accepting those bytes; a stream the node drops makes
//! the next write fail, which the client reports as an outbound failure.
//!
//! A directory stream is held only while the node still waits for the rest of a
//! request. The directory codec refuses a first byte that starts no request at
//! once (`pigeon_net::directory::request_cap`), the node answers nothing and the
//! stream ends gracefully, which the client cannot see: such a stream frees its
//! slot as soon as the node loop has seen it, so whether the fifth one is
//! dropped would depend on the node's scheduling. The directory client therefore
//! starts every stalled request with a byte that does start one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{io, time::Duration};

use libp2p::{
    PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use pigeon_net::{
    directory::{codec::protocol as directory_protocol, request_cap},
    mailbox_v1::protocol,
};
use tokio::time::Instant;

use crate::common::{WAIT, peer_of, served::serve_v1, stall::StallCodec};

/// How long the client keeps watching after every expected stream end has been
/// seen, for ends that come late, and so how long it watches for streams that
/// must not end (the four-stream test). It is as long as the fixed window this
/// test used before. The ends of one test arrive within a few milliseconds of
/// each other on loopback and a write fails within 100 ms of a drop; the margin
/// is for a loaded host. A missing end is not waited for with this: the watch
/// lasts up to `WAIT` for it.
const QUIET_AFTER_EXPECTED: Duration = Duration::from_secs(3);

/// A directory request cap the stalled request must stay under for the whole
/// watch. The stall codec writes one byte per 100 ms, 301 bytes in `WAIT`; a
/// cap near that would let the node finish reading and free the slot.
const MIN_STALLED_REQUEST_CAP: usize = 4096;

/// The client codec of the directory: [`StallCodec`] after a first byte that
/// starts a directory request, so the node keeps reading the stalled request
/// instead of refusing it from its first byte (see the module comment).
#[derive(Debug, Clone, Copy)]
struct DirectoryStallCodec {
    first_byte: u8,
}

impl DirectoryStallCodec {
    /// The codec, with the first byte of a directory request whose cap is far
    /// above what the stall writes during `WAIT`.
    fn new() -> Self {
        let first_byte = (0..=u8::MAX)
            .find(|byte| request_cap(*byte).is_ok_and(|cap| cap >= MIN_STALLED_REQUEST_CAP))
            .expect("the directory has a request tag with a large cap");
        Self { first_byte }
    }
}

impl request_response::Codec for DirectoryStallCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T>(&mut self, protocol: &StreamProtocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        StallCodec.read_request(protocol, io).await
    }

    async fn read_response<T>(&mut self, protocol: &StreamProtocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        StallCodec.read_response(protocol, io).await
    }

    async fn write_request<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        (): (),
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[self.first_byte]).await?;
        StallCodec.write_request(protocol, io, ()).await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        (): (),
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        StallCodec.write_response(protocol, io, ()).await
    }
}

/// The client: one behaviour per protocol, like the node.
#[derive(NetworkBehaviour)]
struct Stalling {
    mailbox: request_response::Behaviour<StallCodec>,
    directory: request_response::Behaviour<DirectoryStallCodec>,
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
            directory: request_response::Behaviour::with_codec(
                DirectoryStallCodec::new(),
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

impl Ended {
    /// Whether at least as many streams ended on each protocol as in `expected`.
    fn reaches(&self, expected: &Ended) -> bool {
        self.mailbox >= expected.mailbox && self.directory >= expected.directory
    }
}

/// Counts the streams the node ends until `expected` is reached and nothing
/// more ended for `QUIET_AFTER_EXPECTED`, or until `WAIT` is over. The caller
/// compares the result with `expected` and so sees the state reached when an
/// end is missing or one too many came.
async fn watch_ended(client: &mut Swarm<Stalling>, expected: &Ended) -> Ended {
    let mut ended = Ended {
        mailbox: 0,
        directory: 0,
    };
    let deadline = Instant::now() + WAIT;
    loop {
        let watch_until = if ended.reaches(expected) {
            (Instant::now() + QUIET_AFTER_EXPECTED).min(deadline)
        } else {
            deadline
        };
        match tokio::time::timeout_at(watch_until, client.select_next_some()).await {
            Err(_) => return ended,
            Ok(SwarmEvent::Behaviour(StallingEvent::Mailbox(
                request_response::Event::OutboundFailure { .. },
            ))) => ended.mailbox += 1,
            Ok(SwarmEvent::Behaviour(StallingEvent::Directory(
                request_response::Event::OutboundFailure { .. },
            ))) => ended.directory += 1,
            Ok(_) => {}
        }
    }
}

/// Starts a node with `node_flags`, opens `streams` stalled requests on each
/// protocol over one connection and reports how many the node ended, given that
/// it is expected to end `expected`.
async fn open_stalled_streams(node_flags: &[&str], streams: usize, expected: &Ended) -> Ended {
    let mut flags = vec!["--request-timeout-secs", "120"];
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
    watch_ended(&mut client, expected).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fifth_inbound_stream_of_a_connection_is_dropped_on_each_protocol() {
    // 5 streams on each protocol, the default cap of 4 each: the node ends
    // exactly the fifth of each and holds the other 8. The client holds 10
    // streams, under the transport limit of 12 (`V = 2 x 4 + 4`) with room for
    // the stream of `identify` the node opens at the start.
    let expected = Ended {
        mailbox: 1,
        directory: 1,
    };
    assert_eq!(open_stalled_streams(&[], 5, &expected).await, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_inbound_streams_on_each_protocol_are_all_held() {
    let expected = Ended {
        mailbox: 0,
        directory: 0,
    };
    assert_eq!(open_stalled_streams(&[], 4, &expected).await, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_flag_sets_the_stream_cap_of_both_protocols() {
    // Four streams on each protocol, a cap of 3 each: the node ends the fourth of
    // each. The client holds 8 streams, under the transport limit of 10
    // (`V = 2 x 3 + 4`) with room for the stream of `identify` the node opens
    // at the start; more would close the connection (`transport_limits`).
    let expected = Ended {
        mailbox: 1,
        directory: 1,
    };
    assert_eq!(
        open_stalled_streams(&["--max-streams-per-connection", "3"], 4, &expected).await,
        expected
    );
}
