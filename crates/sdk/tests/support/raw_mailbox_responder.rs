// SPDX-License-Identifier: AGPL-3.0-only
//! A node that misbehaves, on a real libp2p connection (TCP, Noise, Yamux) that
//! speaks `/pigeon/mailbox/1`, for the tests that need an answer the real node
//! cannot give. The real node's encoder validates every response, so it cannot
//! emit an answer past the caps of `pigeon-proto`; this responder writes the
//! bytes a test hands it, exactly as they are.
//!
//! What it does:
//!
//! - an "intro read" challenge is answered with a fixed nonce, so a test
//!   draws no randomness here;
//! - a read of an intro queue is answered with the bytes of the test, whatever
//!   the proof says (this responder checks no proof: the real node's checks are
//!   covered against the real node);
//! - every other request is answered `DENIED`.
//!
//! Its libp2p identity is fixed too, for the same reason: no random draw.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    future::{Future, ready},
    io,
    time::Duration,
};

use libp2p::{
    StreamProtocol, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    identity::Keypair,
    multiaddr::Protocol,
    noise,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_net::mailbox_v1::protocol;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{ErrorCode, Request, Response, limits::MAX_REQUEST_BYTES},
};
use tokio::task::JoinHandle;

/// The nonce of every challenge this responder issues.
pub const FIXED_NONCE: [u8; 32] = [7; 32];

/// The seed of the fixed libp2p identity of the responder.
const IDENTITY_SEED: [u8; 32] = [0x5a; 32];

/// A responder that reads a request as raw bytes and writes a response as raw
/// bytes.
#[derive(Clone, Default)]
struct RawCodec;

impl request_response::Codec for RawCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut bytes = Vec::new();
        io.take(MAX_REQUEST_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        Ok(bytes)
    }

    fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        ready(Err(io::ErrorKind::Unsupported.into()))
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

/// What to write for the request `bytes`.
fn answer_to(bytes: &[u8], read_answer: &[u8]) -> Vec<u8> {
    let response = match Request::decode(bytes) {
        Ok(Request::Challenge(_)) => Response::Challenge {
            nonce: ChallengeNonce::new(FIXED_NONCE),
        },
        Ok(Request::ReadIntro(_)) => return read_answer.to_vec(),
        _ => Response::Error(ErrorCode::Denied),
    };
    response.encode().unwrap()
}

/// A listening responder. Stopped when dropped.
pub struct RawMailboxResponder {
    address: String,
    task: JoinHandle<()>,
}

impl RawMailboxResponder {
    /// Starts a responder on a loopback TCP port of its choosing that answers a
    /// read of an intro queue with `read_answer`, byte for byte.
    pub async fn start(read_answer: Vec<u8>) -> Self {
        let keypair = Keypair::ed25519_from_bytes(IDENTITY_SEED).unwrap();
        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| {
                request_response::Behaviour::<RawCodec>::new(
                    [(protocol(), ProtocolSupport::Inbound)],
                    request_response::Config::default(),
                )
            })
            .unwrap()
            .with_swarm_config(|config| {
                config.with_idle_connection_timeout(Duration::from_secs(60))
            })
            .build();
        let local_peer = *swarm.local_peer_id();
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address.with(Protocol::P2p(local_peer)).to_string();
            }
        };
        let task = tokio::spawn(async move {
            loop {
                if let SwarmEvent::Behaviour(request_response::Event::Message {
                    message:
                        request_response::Message::Request {
                            request, channel, ..
                        },
                    ..
                }) = swarm.select_next_some().await
                {
                    let answer = answer_to(&request, &read_answer);
                    // The client may have closed the stream already (it does,
                    // for an answer it refuses): nothing to do then.
                    let _ = swarm.behaviour_mut().send_response(channel, answer);
                }
            }
        });
        Self { address, task }
    }

    /// The loopback TCP address, ending in `/p2p/<peer-id>`.
    pub fn address(&self) -> &str {
        &self.address
    }
}

impl Drop for RawMailboxResponder {
    fn drop(&mut self) {
        self.task.abort();
    }
}
