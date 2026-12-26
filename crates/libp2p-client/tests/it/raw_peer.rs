// SPDX-License-Identifier: AGPL-3.0-only
//! A node played below the swarm of `libp2p`: it finishes the handshake of one client and then
//! holds the bare streams of the connection, so a test sees every stream the client opens, with the
//! protocol it proposes there, and opens streams of its own to the client.
//!
//! The peer writes the lines of `multistream-select` by hand. A line is its length and the protocol
//! name with a line feed; every name here is shorter than 128 bytes, so its length is one byte.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::{pin::Pin, task::Poll, time::Duration};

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
    quic, tcp, tls, yamux,
};
use pigeon_crypto::clock::timeout as bounded;
use pigeon_platform::timer::TokioTimer;
use tokio::sync::{mpsc, oneshot};

/// The time the peer waits for a line that the client owes it.
pub const ANSWER: Duration = Duration::from_secs(5);

/// The opening line of `multistream-select`: its length, then the protocol name.
pub const MULTISTREAM_HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
/// The refusal of a proposal, without its length.
const NOT_AVAILABLE: &str = "na";

/// `future` or an error after `limit`, on the tokio timer (the clock rule of ADR 0004 section 4).
pub async fn timeout<F: Future>(limit: Duration, future: F) -> Result<F::Output, ()> {
    bounded(&TokioTimer, limit, future).await.map_err(|_| ())
}

type Opening = oneshot::Sender<SubstreamBox>;

/// The raw peer: a muxer that a task drives, the way to ask that task for a stream, and the streams
/// that the client opened.
pub struct RawPeer {
    openings: mpsc::UnboundedSender<Opening>,
    opened: mpsc::UnboundedReceiver<SubstreamBox>,
}

impl RawPeer {
    /// The peer on `transport`, listening on `listen`: its address with the peer id, and the
    /// peer once the client has dialed it.
    pub async fn listen(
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
                    let (streams, opened) = mpsc::unbounded_channel();
                    tokio::spawn(drive(muxer, requests, streams));
                    let _ = accepted.send(Self { openings, opened });
                    return;
                }
            }
        });
        (format!("{address}/p2p/{peer_id}"), peer)
    }

    /// The next stream the peer opens; it waits for as long as the client allows no stream.
    pub async fn open(&self) -> SubstreamBox {
        let (reply, stream) = oneshot::channel();
        self.openings.send(reply).unwrap();
        stream.await.unwrap()
    }

    /// The next stream that the client opened, or `None` when the connection has ended and every
    /// stream of it was taken.
    pub async fn opened(&mut self) -> Option<SubstreamBox> {
        self.opened.recv().await
    }
}

/// Drives the muxer of the peer: it opens one stream per request and hands over each stream of the
/// client, until the connection or the peer ends.
async fn drive(
    mut muxer: StreamMuxerBox,
    mut requests: mpsc::UnboundedReceiver<Opening>,
    streams: mpsc::UnboundedSender<SubstreamBox>,
) {
    let mut waiting: Option<Opening> = None;
    poll_fn(|cx| {
        loop {
            if waiting.is_none()
                && let Poll::Ready(request) = requests.poll_recv(cx)
            {
                let Some(reply) = request else {
                    return Poll::Ready(());
                };
                waiting = Some(reply);
            }
            if waiting.is_some()
                && let Poll::Ready(stream) = muxer.poll_outbound_unpin(cx)
            {
                let (Ok(stream), Some(reply)) = (stream, waiting.take()) else {
                    return Poll::Ready(());
                };
                let _ = reply.send(stream);
                continue;
            }
            if let Poll::Ready(stream) = muxer.poll_inbound_unpin(cx) {
                let Ok(stream) = stream else {
                    return Poll::Ready(());
                };
                let _ = streams.send(stream);
                continue;
            }
            match muxer.poll_unpin(cx) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await;
}

/// The transport of a raw peer over TCP.
pub fn tcp_transport(keypair: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(Version::V1)
        .authenticate(tls::Config::new(keypair).unwrap())
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

/// The transport of a raw peer over QUIC.
pub fn quic_transport(keypair: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    quic::tokio::Transport::new(quic::Config::new(keypair))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

/// The next line of `stream`, without its length and its line feed.
async fn line(stream: &mut SubstreamBox) -> String {
    let read = async {
        let mut length = [0_u8; 1];
        stream.read_exact(&mut length).await.unwrap();
        assert!(length[0] < 0x80, "a protocol name of one length byte");
        let mut line = vec![0_u8; usize::from(length[0])];
        stream.read_exact(&mut line).await.unwrap();
        String::from_utf8(line).unwrap()
    };
    let line = timeout(ANSWER, read).await.expect("the line comes in time");
    line.strip_suffix('\n').unwrap().to_owned()
}

/// Reads the opening line that the client writes on every stream.
async fn opening_line(stream: &mut SubstreamBox) {
    let opening = line(stream).await;
    assert_eq!(opening.as_bytes(), &MULTISTREAM_HEADER[1..19]);
}

/// The first protocol that the client proposes on a stream it opened.
pub async fn proposal_on(stream: &mut SubstreamBox) -> String {
    opening_line(stream).await;
    line(stream).await
}

/// Proposes `protocols` one after the other on a stream to the client: the first that the client
/// accepts, which ends the negotiation, or `None` when it refused them all.
pub async fn accepted_of<'a>(stream: &mut SubstreamBox, protocols: &[&'a str]) -> Option<&'a str> {
    stream.write_all(MULTISTREAM_HEADER).await.unwrap();
    stream.flush().await.unwrap();
    opening_line(stream).await;
    for protocol in protocols {
        let length = u8::try_from(protocol.len() + 1).unwrap();
        assert!(length < 0x80, "a protocol name of one length byte");
        let proposal = [&[length], protocol.as_bytes(), b"\n"].concat();
        stream.write_all(&proposal).await.unwrap();
        stream.flush().await.unwrap();
        let answer = line(stream).await;
        if answer != NOT_AVAILABLE {
            assert_eq!(answer, *protocol, "an acceptance repeats the name");
            return Some(protocol);
        }
    }
    None
}
