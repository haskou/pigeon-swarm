// SPDX-License-Identifier: AGPL-3.0-only
//! `/pigeon/mailbox/0` is retired and removed (PS-585; ADR 0021 section 2.12):
//! a dial to it fails because the node does not support the protocol, on an
//! in-process node and on the `pigeon-node` binary alike, while the same
//! connection serves `/pigeon/mailbox/1`.
//!
//! The client below speaks the retired protocol id with raw bytes, because no
//! typed client of it exists any more. Any bytes would do: the node must not
//! get as far as reading them. If a node registered the protocol again, the
//! request would fail some other way (a closed stream or an answer), never as
//! `UnsupportedProtocols`, and these tests would fail.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_platform::data_dir::private_tempdir;

use std::io;

use common::{NodeProcess, TestClient, WAIT, is_probe_answer, peer_of, probe_request, served};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, OutboundFailure, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};

/// The protocol id of the retired protocol. Spelled out here on purpose: the
/// product code no longer holds it.
const RETIRED_PROTOCOL: &str = "/pigeon/mailbox/0";

/// Largest answer the client reads; the node must send none.
const MAX_ANSWER_BYTES: u64 = 4096;

/// Writes and reads bytes verbatim.
#[derive(Debug, Default, Clone, Copy)]
struct BytesCodec;

impl request_response::Codec for BytesCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut bytes = Vec::new();
        io.take(MAX_ANSWER_BYTES).read_to_end(&mut bytes).await?;
        Ok(bytes)
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut bytes = Vec::new();
        io.take(MAX_ANSWER_BYTES).read_to_end(&mut bytes).await?;
        Ok(bytes)
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&request).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&response).await
    }
}

/// A client that sends bytes on the retired protocol id.
struct RetiredClient {
    swarm: Swarm<request_response::Behaviour<BytesCodec>>,
}

impl RetiredClient {
    fn new() -> Self {
        let swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| {
                request_response::Behaviour::new(
                    [(
                        StreamProtocol::new(RETIRED_PROTOCOL),
                        ProtocolSupport::Outbound,
                    )],
                    request_response::Config::default(),
                )
            })
            .unwrap()
            .build();
        Self { swarm }
    }

    /// Dials `addr` (ending in `/p2p/..`) and waits until connected.
    async fn connect(&mut self, addr: &Multiaddr) -> PeerId {
        let peer = peer_of(addr);
        self.swarm.dial(addr.clone()).unwrap();
        tokio::time::timeout(WAIT, async {
            loop {
                if let SwarmEvent::ConnectionEstablished { peer_id, .. } =
                    self.swarm.select_next_some().await
                    && peer_id == peer
                {
                    return;
                }
            }
        })
        .await
        .expect("timed out connecting");
        peer
    }

    /// Sends `bytes` as one request on the retired protocol id and waits for
    /// the outcome.
    async fn request(&mut self, peer: PeerId, bytes: Vec<u8>) -> Result<Vec<u8>, OutboundFailure> {
        let id = self.swarm.behaviour_mut().send_request(&peer, bytes);
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    }) if request_id == id => return Ok(response),
                    SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                        request_id,
                        error,
                        ..
                    }) if request_id == id => return Err(error),
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for the outcome")
    }
}

/// Requests of the shapes the retired protocol took (protobuf `Put`, `Get`,
/// `Register` and `Challenge` envelopes are all just bytes to the node that
/// does not support the protocol), and an empty one.
fn retired_requests() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![0x0A, 0x00],
        vec![0x12, 0x02, 0x0A, 0x00],
        vec![0x1A, 0x22, 0x0A, 0x20]
            .into_iter()
            .chain([0x5A; 32])
            .collect(),
        vec![0xFF; 1024],
    ]
}

async fn assert_every_retired_request_is_unsupported(addr: &Multiaddr) {
    let mut client = RetiredClient::new();
    let node = client.connect(addr).await;
    for bytes in retired_requests() {
        let outcome = client.request(node, bytes).await;
        assert!(
            matches!(outcome, Err(OutboundFailure::UnsupportedProtocols)),
            "a dial to {RETIRED_PROTOCOL} must fail as an unsupported protocol, got {outcome:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_to_the_retired_mailbox_protocol_fails_as_unsupported_on_an_in_process_node() {
    let node = served::serve_v1(served::OPEN).await;
    assert_every_retired_request_is_unsupported(&node.addr).await;

    // The node is up and serves `/pigeon/mailbox/1` on a connection of its own:
    // the failure above is the protocol, not the node.
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let answer = client.request_v1(peer, probe_request()).await.unwrap();
    assert!(is_probe_answer(&answer), "{answer:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_to_the_retired_mailbox_protocol_fails_as_unsupported_on_the_node_binary() {
    let dir = private_tempdir().unwrap();
    let node = NodeProcess::spawn(dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    let addr = node.listen_addr("/tcp/");
    assert_every_retired_request_is_unsupported(&addr).await;
}
