// SPDX-License-Identifier: AGPL-3.0-only
//! A node of a private network that a test scripts, on real connections (TCP, TLS, Yamux): it
//! answers the entry of a connection or not, and writes down every request with the peer id that
//! the handshake of its connection proved.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use libp2p::{
    PeerId, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    multiaddr::Protocol,
    request_response::{self, ProtocolSupport, ResponseChannel},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, tls, yamux,
};
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::{self, DirectoryRequest, DirectoryResponse, ProveAccess},
    identity_records::NetworkId,
    mailbox_v1::{self, ChallengeRequest, Request, Response},
};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::support::raw_mailbox_responder::{FIXED_NONCE, RawCodec};

/// The longest wait of a test for something that the client owes the node.
pub const LIMIT: Duration = Duration::from_secs(10);

/// What the node does with the entry of a connection, and with the first request after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// It answers all of it; a request after the entry is refused.
    Answers,
    /// It never answers `OpenNetwork` and keeps the connection.
    IsSilent,
    /// It answers `OpenNetwork` with a refusal.
    RefusesTheNetwork,
    /// It opens the network and answers the proof with a refusal.
    RefusesTheProof,
    /// It opens the network and answers the proof with the list `listed`.
    Lists { incomplete: bool },
    /// It closes the connection on the first request after the entry, without an answer.
    ClosesOnARequest,
}

/// One thing that a client did on a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Did {
    Open(NetworkId),
    AskAccessChallenge([u8; 32]),
    Prove(Box<ProveAccess>),
    /// Any request that enters no network.
    Ask,
    /// The connection is closed.
    Close,
}

type Log = Arc<Mutex<Vec<(PeerId, Did)>>>;

#[derive(NetworkBehaviour)]
struct Serves {
    directory: request_response::Behaviour<RawCodec>,
    mailbox: request_response::Behaviour<RawCodec>,
}

/// The node. Stopped when dropped.
pub struct PrivateNode {
    address: String,
    peer: PeerId,
    log: Log,
    closes: mpsc::UnboundedSender<()>,
    task: JoinHandle<()>,
}

impl PrivateNode {
    /// Starts a node on a loopback port that follows `script`.
    pub async fn start(script: Script) -> Self {
        let mut swarm = swarm();
        let peer = *swarm.local_peer_id();
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address.with(Protocol::P2p(peer)).to_string();
            }
        };
        crate::support::type_node(&address);
        let log = Log::default();
        let (closes, asked) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve(swarm, script, Arc::clone(&log), asked));
        Self {
            address,
            peer,
            log,
            closes,
            task,
        }
    }

    /// The loopback address, ending in `/p2p/<peer-id>`.
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// The nonce of every challenge of this node.
    pub fn nonce() -> ChallengeNonce {
        ChallengeNonce::new(FIXED_NONCE)
    }

    /// Everything the clients did so far, with the client of each.
    pub fn log(&self) -> Vec<(PeerId, Did)> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What the clients did so far, without who did it.
    pub fn done(&self) -> Vec<Did> {
        self.log().into_iter().map(|(_, did)| did).collect()
    }

    /// Waits until the clients did `count` things.
    pub async fn until_done(&self, count: usize) {
        let there = async {
            while self.log().len() < count {
                TokioTimer.sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(&TokioTimer, LIMIT, there)
            .await
            .unwrap_or_else(|_| panic!("{count} things were due: {:?}", self.done()));
    }

    /// Closes every connection, and waits until the client can have seen it.
    pub async fn close_connections(&self) {
        let before = self.log().len();
        self.closes.send(()).unwrap();
        self.until_done(before + 1).await;
        TokioTimer.sleep(Duration::from_millis(200)).await;
    }
}

impl Drop for PrivateNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn swarm() -> Swarm<Serves> {
    let serves = |protocol| {
        request_response::Behaviour::new(
            [(protocol, ProtocolSupport::Inbound)],
            request_response::Config::default(),
        )
    };
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| Serves {
            directory: serves(pigeon_net::directory::codec::protocol()),
            mailbox: serves(pigeon_net::mailbox_v1::protocol()),
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_mins(5)))
        .build()
}

async fn serve(
    mut swarm: Swarm<Serves>,
    script: Script,
    log: Log,
    mut closes: mpsc::UnboundedReceiver<()>,
) {
    let write = |peer, did| {
        log.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((peer, did));
    };
    // A channel that is dropped ends its stream, and a silent node does not do that.
    let mut unanswered = Vec::new();
    loop {
        let event = tokio::select! {
            event = swarm.select_next_some() => event,
            Some(()) = closes.recv() => {
                let peers: Vec<PeerId> = swarm.connected_peers().copied().collect();
                for peer in peers {
                    let _ = swarm.disconnect_peer_id(peer);
                }
                continue;
            }
        };
        match event {
            SwarmEvent::Behaviour(ServesEvent::Directory(event)) => {
                if let Some((peer, request, channel)) = request_of(event) {
                    let (did, answer) = directory_answer(&request, script);
                    let enters = did != Did::Ask;
                    write(peer, did);
                    match answer {
                        _ if script == Script::ClosesOnARequest && !enters => {
                            let _ = swarm.disconnect_peer_id(peer);
                        }
                        Some(answer) => {
                            let answer = answer.encode().unwrap();
                            let _ = swarm
                                .behaviour_mut()
                                .directory
                                .send_response(channel, answer);
                        }
                        None => unanswered.push(channel),
                    }
                }
            }
            SwarmEvent::Behaviour(ServesEvent::Mailbox(event)) => {
                if let Some((peer, request, channel)) = request_of(event) {
                    let (did, answer) = mailbox_answer(&request);
                    write(peer, did);
                    let answer = answer.encode().unwrap();
                    let _ = swarm.behaviour_mut().mailbox.send_response(channel, answer);
                }
            }
            SwarmEvent::ConnectionClosed { peer_id, .. } => write(peer_id, Did::Close),
            _ => {}
        }
    }
}

type Asked = (PeerId, Vec<u8>, ResponseChannel<Vec<u8>>);

fn request_of(event: request_response::Event<Vec<u8>, Vec<u8>>) -> Option<Asked> {
    match event {
        request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
            ..
        } => Some((peer, request, channel)),
        _ => None,
    }
}

/// The networks of the list of [`Script::Lists`].
fn listed() -> Vec<NetworkId> {
    [&b"n1"[..], b"public"]
        .map(|id| NetworkId::new(id.to_vec()).unwrap())
        .to_vec()
}

fn directory_answer(request: &[u8], script: Script) -> (Did, Option<DirectoryResponse>) {
    let refusal = || Some(DirectoryResponse::error(directory::ErrorCode::Invalid));
    match DirectoryRequest::decode(request).expect("a request of the protocol") {
        DirectoryRequest::OpenNetwork { network_id } => {
            let answer = match script {
                Script::IsSilent => None,
                Script::RefusesTheNetwork => refusal(),
                _ => Some(DirectoryResponse::OpenNetwork),
            };
            (Did::Open(network_id), answer)
        }
        DirectoryRequest::ProveAccess(proof) => {
            let answer = if script == Script::RefusesTheProof {
                refusal()
            } else {
                let (networks, incomplete) = match script {
                    Script::Lists { incomplete } => (listed(), incomplete),
                    _ => (Vec::new(), false),
                };
                Some(DirectoryResponse::ProveAccess {
                    networks,
                    incomplete,
                })
            };
            (Did::Prove(proof), answer)
        }
        _ => (Did::Ask, refusal()),
    }
}

fn mailbox_answer(request: &[u8]) -> (Did, Response) {
    let challenge = Response::Challenge {
        nonce: PrivateNode::nonce(),
    };
    match Request::decode(request).expect("a request of the protocol") {
        Request::Challenge(ChallengeRequest::NetworkAccess(account)) => {
            (Did::AskAccessChallenge(account), challenge)
        }
        Request::Challenge(_) => (Did::Ask, challenge),
        _ => (Did::Ask, Response::Error(mailbox_v1::ErrorCode::Denied)),
    }
}
