// SPDX-License-Identifier: AGPL-3.0-only
//! The wiring of the client connection (ADR 0021 section 2.14, "The client connection"): a real
//! `Libp2pDirectoryNode` (so `build_swarm` of the crate) dials a raw peer that opens streams to it,
//! and the peer counts what the client accepts.
//!
//! `build_swarm` hands the windows of `TransportWindows::CLIENT` to `yamux` and to QUIC in two
//! closures that no mutant of `cargo-mutants` can replace, and the builders themselves are pinned in
//! `pigeon-net`. These tests are the only ones that fail when a transport of the client goes back to
//! a library default (512 `yamux` streams, 256 QUIC streams).
//!
//! The peer opens streams and writes the opening line of `multistream-select` on each, so the
//! client holds every one of them in negotiation (the node answers on the protocol line, which
//! the peer never sends).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{pin::Pin, time::Duration};

use libp2p::{
    PeerId, Transport as _,
    core::{
        muxing::{StreamMuxerBox, StreamMuxerExt as _, SubstreamBox},
        transport::{Boxed, ListenerId, TransportEvent},
        upgrade::Version,
    },
    futures::{AsyncReadExt as _, AsyncWriteExt as _, future::poll_fn},
    identity::Keypair,
    multiaddr::Multiaddr,
    noise, quic, tcp, yamux,
};
use pigeon_crypto::clock::timeout as bounded;
use pigeon_libp2p_client::directory_node::Libp2pDirectoryNode;
use pigeon_platform::timer::TokioTimer;
use tokio::sync::{mpsc, oneshot};

/// The streams a client connection holds on `yamux` (`Vc`, ADR 0021 section 2.14).
const CLIENT_TCP_STREAMS: usize = 4;
/// The streams a node may open to a client on QUIC (`Ic`).
const CLIENT_QUIC_STREAMS: usize = 2;
/// The time the peer waits for the answer of a stream that the client holds.
const ANSWER: Duration = Duration::from_secs(5);
/// The time the peer waits for a stream the client does not allow, which no library default would
/// make it wait for.
const REFUSAL: Duration = Duration::from_secs(2);

/// `future` or an error after `limit`, on the tokio timer (the clock rule of ADR 0004 section 4).
async fn timeout<F: std::future::Future>(limit: Duration, future: F) -> Result<F::Output, ()> {
    bounded(&TokioTimer, limit, future).await.map_err(|_| ())
}

/// The opening line of `multistream-select`: its length, then the protocol name.
const MULTISTREAM_HEADER: &[u8] = b"\x13/multistream/1.0.0\n";

type Opening = oneshot::Sender<SubstreamBox>;

/// The raw peer: a muxer that a task drives, and the way to ask that task for a stream.
struct RawPeer {
    openings: mpsc::UnboundedSender<Opening>,
}

impl RawPeer {
    /// The peer on `transport`, listening on `listen`: its address with the peer id, and the
    /// peer once the client has dialed it.
    async fn listen(
        mut transport: Boxed<(PeerId, StreamMuxerBox)>,
        peer_id: PeerId,
        listen: &str,
    ) -> (String, oneshot::Receiver<Self>) {
        transport
            .listen_on(ListenerId::next(), listen.parse().unwrap())
            .unwrap();
        let address: Multiaddr = loop {
            let event = poll_fn(|cx| Pin::new(&mut transport).poll(cx)).await;
            if let TransportEvent::NewAddress { listen_addr, .. } = event {
                break listen_addr;
            }
        };
        let (accepted, peer) = oneshot::channel();
        tokio::spawn(async move {
            loop {
                let event = poll_fn(|cx| Pin::new(&mut transport).poll(cx)).await;
                if let TransportEvent::Incoming { upgrade, .. } = event {
                    let (_, muxer) = upgrade.await.unwrap();
                    let (openings, requests) = mpsc::unbounded_channel();
                    tokio::spawn(drive(muxer, requests));
                    let _ = accepted.send(Self { openings });
                    return;
                }
            }
        });
        (format!("{address}/p2p/{peer_id}"), peer)
    }

    /// The next stream the peer opens; it waits for as long as the client allows no stream.
    async fn open(&self) -> SubstreamBox {
        let (reply, stream) = oneshot::channel();
        self.openings.send(reply).unwrap();
        stream.await.unwrap()
    }
}

/// Drives the muxer of the peer and opens one stream per request.
async fn drive(mut muxer: StreamMuxerBox, mut requests: mpsc::UnboundedReceiver<Opening>) {
    loop {
        tokio::select! {
            event = poll_fn(|cx| muxer.poll_unpin(cx)) => {
                if event.is_err() {
                    return;
                }
            }
            request = requests.recv() => {
                let Some(reply) = request else { return };
                let stream = poll_fn(|cx| {
                    let _ = muxer.poll_unpin(cx);
                    muxer.poll_outbound_unpin(cx)
                })
                .await;
                match stream {
                    Ok(stream) => {
                        let _ = reply.send(stream);
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

/// Writes the opening line on a stream and reports whether the client answers with its own: it
/// does when it holds the stream in negotiation.
async fn client_answers(stream: &mut SubstreamBox, wait: Duration) -> bool {
    stream.write_all(MULTISTREAM_HEADER).await.unwrap();
    stream.flush().await.unwrap();
    let mut line = [0_u8; 32];
    matches!(timeout(wait, stream.read(&mut line)).await, Ok(Ok(read)) if read > 0)
}

fn tcp_transport(keypair: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(Version::V1)
        .authenticate(noise::Config::new(keypair).unwrap())
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

fn quic_transport(keypair: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    quic::tokio::Transport::new(quic::Config::new(keypair))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

/// A peer identity that needs no random source.
fn peer_key(seed: u8) -> Keypair {
    Keypair::ed25519_from_bytes([seed; 32]).unwrap()
}

#[tokio::test]
async fn a_client_on_tcp_holds_four_streams_of_a_node_and_refuses_the_fifth() {
    let key = peer_key(7);
    let (address, peer) = RawPeer::listen(
        tcp_transport(&key),
        key.public().to_peer_id(),
        "/ip4/127.0.0.1/tcp/0",
    )
    .await;
    let _client = Libp2pDirectoryNode::connect(&address).await.unwrap();
    let peer = peer.await.unwrap();

    // The first four streams are accepted and held in negotiation.
    let mut held = Vec::new();
    for index in 0..CLIENT_TCP_STREAMS {
        let mut stream = peer.open().await;
        assert!(
            client_answers(&mut stream, ANSWER).await,
            "stream {} of the node is accepted",
            index + 1
        );
        held.push(stream);
    }
    // The fifth meets the go-away of `yamux`: the client never answers it. With the library
    // default of 512 streams it would.
    let mut fifth = peer.open().await;
    assert!(
        !client_answers(&mut fifth, REFUSAL).await,
        "stream 5 of the node is refused"
    );
}

#[tokio::test]
async fn a_client_on_quic_lets_a_node_open_two_streams_and_blocks_the_third() {
    let key = peer_key(9);
    let (address, peer) = RawPeer::listen(
        quic_transport(&key),
        key.public().to_peer_id(),
        "/ip4/127.0.0.1/udp/0/quic-v1",
    )
    .await;
    let _client = Libp2pDirectoryNode::connect(&address).await.unwrap();
    let peer = peer.await.unwrap();

    let mut held = Vec::new();
    for index in 0..CLIENT_QUIC_STREAMS {
        let mut stream = timeout(ANSWER, peer.open())
            .await
            .expect("the client allows the stream");
        assert!(
            client_answers(&mut stream, ANSWER).await,
            "stream {} of the node is accepted",
            index + 1
        );
        held.push(stream);
    }
    // The third waits for stream credit that the client does not give. With the library default
    // of 256 streams it opens at once.
    assert!(
        timeout(REFUSAL, peer.open()).await.is_err(),
        "stream 3 of the node is blocked"
    );
}
