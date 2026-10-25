// SPDX-License-Identifier: AGPL-3.0-only
//! A client that sends **bytes** on `/pigeon/mailbox/1`, for the requests no
//! typed client can build: a message that is not protobuf, not canonical, too
//! large, or a challenge for the intro ticket purpose. The swarm is a real one
//! (TCP, Noise, Yamux); only the codec differs from the node's: it writes the
//! request bytes as given and reads the response with the protocol's own
//! decoder.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::io;

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, OutboundFailure, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_proto::mailbox_v1::{PROTOCOL_NAME, Response, limits::MAX_RESPONSE_BYTES};

use super::{WAIT, peer_of};

/// Writes request bytes verbatim; decodes responses as the protocol does.
#[derive(Debug, Default, Clone, Copy)]
pub struct RawCodec;

impl request_response::Codec for RawCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Response;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut bytes = Vec::new();
        io.read_to_end(&mut bytes).await?;
        Ok(bytes)
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut bytes = Vec::new();
        io.take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        Response::decode(&bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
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
        response: Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = response
            .encode()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        io.write_all(&bytes).await
    }
}

/// A client that sends request bytes on `/pigeon/mailbox/1`.
pub struct RawClient {
    swarm: Swarm<request_response::Behaviour<RawCodec>>,
}

impl RawClient {
    /// A client with a fresh identity.
    pub fn new() -> Self {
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
                        StreamProtocol::new(PROTOCOL_NAME),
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
    pub async fn connect(&mut self, addr: &Multiaddr) -> PeerId {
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

    /// Sends `bytes` as one request and waits for the response.
    pub async fn request(
        &mut self,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<Response, OutboundFailure> {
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
        .expect("timed out waiting for a response")
    }
}
