// SPDX-License-Identifier: AGPL-3.0-only
//! A real `libp2p` node over TCP that serves the probe protocol, which exists only in these tests,
//! `/pigeon-test/probe/0` and `/pigeon-test/probe/1`. It answers a request with the id that it
//! negotiated, and it reports which peer id each connection presented.
#![expect(
    clippy::unwrap_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::{io, time::Duration};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, tls, yamux,
};
use pigeon_libp2p_client::offer::ProtocolOffer;
use tokio::sync::mpsc;

pub const PROBE_NAME: &str = "probe";
/// More than any id or request of these tests.
const READ_CAP: u64 = 256;

fn probe_id(version: u32) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/pigeon-test/probe/{version}")).unwrap()
}

/// The ids that a client speaks, as an offer above `floor`.
pub fn offer(speaks: &[u32], floor: u32) -> ProtocolOffer {
    let speaks = speaks.iter().map(|version| (*version, probe_id(*version)));
    ProtocolOffer::new(PROBE_NAME, speaks, floor).unwrap()
}

/// The codec of the probe: a request is some bytes, and the response is the text of the id that the
/// node negotiated, so the client learns which version it got.
#[derive(Clone, Default)]
pub struct ProbeCodec;

async fn read_all<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io.take(READ_CAP).read_to_end(&mut bytes).await?;
    Ok(bytes)
}

async fn write_all<T: AsyncWrite + Unpin + Send>(io: &mut T, bytes: &[u8]) -> io::Result<()> {
    io.write_all(bytes).await?;
    io.close().await
}

impl request_response::Codec for ProbeCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read_all(io).await
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read_all(io).await
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()> {
        write_all(io, &request).await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        _response: Vec<u8>,
    ) -> io::Result<()> {
        write_all(io, protocol.as_ref().as_bytes()).await
    }
}

/// What the node learned of a connection: the peer id is the one the handshake proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// A connection of this peer came up.
    Up(PeerId),
    /// The connection of this peer closed.
    Down(PeerId),
}

/// A node on a loopback TCP port that answers every request of the probe protocol.
pub struct ProbeNode {
    /// Where it listens; it ends in the peer id of the node.
    pub address: String,
    seen: mpsc::UnboundedReceiver<Seen>,
}

impl ProbeNode {
    /// A node that serves the probe versions `serves` and closes a connection that is idle for
    /// `idle`.
    pub async fn start(serves: &[u32], idle: Duration) -> Self {
        let protocols: Vec<_> = serves
            .iter()
            .map(|version| (probe_id(*version), ProtocolSupport::Inbound))
            .collect();
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                tls::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| {
                request_response::Behaviour::<ProbeCodec>::new(
                    protocols,
                    request_response::Config::default(),
                )
            })
            .unwrap()
            .with_swarm_config(|config| config.with_idle_connection_timeout(idle))
            .build();
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>().unwrap())
            .unwrap();
        let local = *swarm.local_peer_id();
        let listen = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        };
        let (report, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                // A test that reads no report has dropped the receiver.
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        let _ = report.send(Seen::Up(peer_id));
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        let _ = report.send(Seen::Down(peer_id));
                    }
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Request { channel, .. },
                        ..
                    }) => {
                        let _ = swarm.behaviour_mut().send_response(channel, Vec::new());
                    }
                    _ => {}
                }
            }
        });
        Self {
            address: format!("{listen}/p2p/{local}"),
            seen,
        }
    }

    /// The next connection that came up or closed.
    pub async fn seen(&mut self) -> Seen {
        self.seen.recv().await.unwrap()
    }
}

/// The address of a [`ProbeNode`] that serves `serves` and closes no connection of a test.
pub async fn probe_node(serves: &[u32]) -> String {
    ProbeNode::start(serves, Duration::from_secs(60))
        .await
        .address
}
