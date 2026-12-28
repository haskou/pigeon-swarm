// SPDX-License-Identifier: AGPL-3.0-only
//! A client that speaks the transport and nothing above it: it connects over TCP
//! (TLS and `yamux`) or QUIC, opens substreams and holds them, and negotiates a
//! protocol on one of them by hand. The tests of the transport limits of the node
//! (ADR 0021 section 2.14) need streams that a `libp2p` swarm never
//! produces: streams on which nothing is negotiated, more of them than the node
//! admits, and one valid request behind them.
//!
//! A substream is only seen by the node once something is written on it (`yamux`
//! sends its `SYN` with the first frame), so [`RawClient::open_silent`] writes the
//! first byte of a multistream-select header and nothing more: the node's
//! listener waits for the rest, which is a stream that is negotiating.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::{
        Endpoint, Transport as _,
        muxing::{StreamMuxerBox, StreamMuxerExt as _, SubstreamBox},
        transport::{DialOpts, PortUse},
        upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo, Version},
    },
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, io::BufWriter},
    identity::Keypair,
    pnet::{PnetConfig, PreSharedKey},
    quic, tcp, tls, yamux,
};
use pigeon_proto::mailbox_v1::{Request, Response};
use tokio::sync::{mpsc, oneshot, watch};

/// The reply of one request to open a substream.
type OpenReply = oneshot::Sender<io::Result<SubstreamBox>>;

/// The first byte of a multistream-select header: the length of the line
/// `/multistream/1.0.0\n` (19). The listener waits for the other 18.
const HEADER_LENGTH_BYTE: u8 = 19;

/// A connection to a node, driven by a task of its own so that its substreams
/// make progress while a test waits on something else.
pub struct RawClient {
    open: mpsc::UnboundedSender<OpenReply>,
    closed: watch::Receiver<bool>,
    /// The streams the node opened towards this client, each one dropped as it
    /// arrives.
    inbound: Arc<AtomicUsize>,
}

impl RawClient {
    /// Connects over TCP to `addr` (a `/p2p/` suffix is ignored).
    pub async fn connect_tcp(addr: &Multiaddr) -> Self {
        Self::connect_tcp_as(addr, &crate::common::test_keypair()).await
    }

    /// Connects over TCP to `addr` with the key `keypair`.
    pub async fn connect_tcp_as(addr: &Multiaddr, keypair: &Keypair) -> Self {
        let transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(Version::V1Lazy)
            .authenticate(tls::Config::new(keypair).unwrap())
            .multiplex(yamux::Config::default())
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        Self::connect(transport, addr).await
    }

    /// Connects over TCP to `addr` with the key `keypair`, and hands out the streams that
    /// the node opens instead of dropping them.
    pub async fn connect_tcp_taking(
        addr: &Multiaddr,
        keypair: &Keypair,
    ) -> (Self, mpsc::UnboundedReceiver<SubstreamBox>) {
        let transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(Version::V1Lazy)
            .authenticate(tls::Config::new(keypair).unwrap())
            .multiplex(yamux::Config::default())
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        Self::connect_taking(transport, addr).await
    }

    /// Connects over TCP to `addr` like [`RawClient::connect_tcp`], but flushes
    /// what `yamux` writes at most every [`FLUSH_AFTER`] instead of after every
    /// frame ([`LazyFlush`]). The node sees the same `yamux` frames, one byte
    /// each if that is what the streams write; they only share a TLS record and
    /// a TCP segment, as the frames of a peer that writes them in bulk do. Without
    /// it, every one-byte frame costs a TLS record and a write on each side, and
    /// a loaded host cannot fill the windows of [`flood_one_byte_frames`] before
    /// the node ends the negotiation (10 s).
    pub async fn connect_tcp_batched(addr: &Multiaddr) -> Self {
        let keypair = crate::common::test_keypair();
        let transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(Version::V1Lazy)
            .authenticate(tls::Config::new(&keypair).unwrap())
            .multiplex(LazyFlushYamux(yamux::Config::default()))
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        Self::connect(transport, addr).await
    }

    /// Connects to `addr`, the listener of a private network, with the network
    /// key `key` and the key `keypair`.
    pub async fn connect_pnet_as(addr: &Multiaddr, keypair: &Keypair, key: PreSharedKey) -> Self {
        Self::connect_pnet_taking(addr, keypair, key).await.0
    }

    /// Connects like [`RawClient::connect_pnet_as`], and hands out the streams that the
    /// node opens instead of dropping them.
    pub async fn connect_pnet_taking(
        addr: &Multiaddr,
        keypair: &Keypair,
        key: PreSharedKey,
    ) -> (Self, mpsc::UnboundedReceiver<SubstreamBox>) {
        let transport = tcp::tokio::Transport::new(tcp::Config::default())
            .and_then(move |socket, _| PnetConfig::new(key).handshake(socket))
            .upgrade(Version::V1)
            .authenticate(tls::Config::new(keypair).unwrap())
            .multiplex(yamux::Config::default())
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        Self::connect_taking(transport, addr).await
    }

    /// Connects over QUIC to `addr` (a `/p2p/` suffix is ignored).
    pub async fn connect_quic(addr: &Multiaddr) -> Self {
        Self::connect_quic_as(addr, &crate::common::test_keypair()).await
    }

    /// Connects over QUIC to `addr` with the key `keypair`.
    pub async fn connect_quic_as(addr: &Multiaddr, keypair: &Keypair) -> Self {
        let transport = quic::tokio::Transport::new(quic::Config::new(keypair))
            .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
            .boxed();
        Self::connect(transport, addr).await
    }

    async fn connect(
        transport: libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)>,
        addr: &Multiaddr,
    ) -> Self {
        // With the receiver gone, each stream of the node is dropped as it arrives.
        Self::connect_taking(transport, addr).await.0
    }

    async fn connect_taking(
        mut transport: libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)>,
        addr: &Multiaddr,
    ) -> (Self, mpsc::UnboundedReceiver<SubstreamBox>) {
        let mut addr = addr.clone();
        if matches!(
            addr.iter().last(),
            Some(libp2p::multiaddr::Protocol::P2p(_))
        ) {
            addr.pop();
        }
        let dial = transport
            .dial(
                addr,
                DialOpts {
                    role: Endpoint::Dialer,
                    port_use: PortUse::New,
                },
            )
            .expect("the transport cannot dial this address");
        let (_peer, muxer) = tokio::time::timeout(super::WAIT, dial)
            .await
            .expect("timed out connecting")
            .expect("the handshake failed");
        Self::over(transport, muxer)
    }

    /// The client of a connection that is up, and the streams that the node opens on it.
    pub(super) fn over(
        transport: libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)>,
        muxer: StreamMuxerBox,
    ) -> (Self, mpsc::UnboundedReceiver<SubstreamBox>) {
        let (open, requests) = mpsc::unbounded_channel();
        let (closed_sender, closed) = watch::channel(false);
        let inbound = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&inbound);
        let (taking, taken) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            // The transport stays alive as long as the connection: a QUIC
            // endpoint is owned by it.
            let _transport = transport;
            drive(muxer, requests, &seen, &taking).await;
            let _ = closed_sender.send(true);
        });
        let client = Self {
            open,
            closed,
            inbound,
        };
        (client, taken)
    }

    /// Opens a substream. Waits for as long as the transport has no room for one
    /// (QUIC: the peer's limit of concurrent streams). An error is a connection
    /// that is closed.
    pub async fn open(&self) -> io::Result<SubstreamBox> {
        let (reply, opened) = oneshot::channel();
        self.open
            .send(reply)
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
        opened
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?
    }

    /// Opens a substream and writes the first byte of a multistream-select
    /// header on it, so that the node sees a stream on which a protocol is being
    /// negotiated and never finishes. Keep the stream: dropping it ends it.
    ///
    /// # Errors
    /// The connection is closed.
    pub async fn open_silent(&self) -> io::Result<SubstreamBox> {
        let mut stream = self.open().await?;
        stream.write_all(&[HEADER_LENGTH_BYTE]).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// How many streams the node has opened towards this client so far: the
    /// proof request of a node that asks, or Identify.
    pub fn inbound_streams_seen(&self) -> usize {
        self.inbound.load(Ordering::Relaxed)
    }

    /// Whether the connection is closed, waiting at most `within` for it to be.
    pub async fn closed_within(&mut self, within: Duration) -> bool {
        tokio::time::timeout(within, self.closed.wait_for(|closed| *closed))
            .await
            .is_ok()
    }
}

/// Runs the muxer until the connection ends: answers the requests to open a
/// substream, hands the substreams the node opens (`identify`) to `taking` and polls
/// the connection itself.
async fn drive(
    mut muxer: StreamMuxerBox,
    mut requests: mpsc::UnboundedReceiver<OpenReply>,
    inbound: &AtomicUsize,
    taking: &mpsc::UnboundedSender<SubstreamBox>,
) {
    let mut opening: Option<OpenReply> = None;
    let ended = poll_fn(|cx| {
        loop {
            let mut progressed = false;
            if opening.is_none()
                && let Poll::Ready(Some(reply)) = requests.poll_recv(cx)
            {
                opening = Some(reply);
            }
            if let Some(reply) = opening.take() {
                match muxer.poll_outbound_unpin(cx) {
                    Poll::Ready(Ok(stream)) => {
                        let _ = reply.send(Ok(stream));
                        progressed = true;
                    }
                    Poll::Ready(Err(error)) => {
                        let _ = reply.send(Err(io::Error::other(error)));
                        return Poll::Ready(());
                    }
                    Poll::Pending => opening = Some(reply),
                }
            }
            match muxer.poll_inbound_unpin(cx) {
                Poll::Ready(Ok(stream)) => {
                    inbound.fetch_add(1, Ordering::Relaxed);
                    let _ = taking.send(stream);
                    progressed = true;
                }
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            match muxer.poll_unpin(cx) {
                Poll::Ready(Ok(_event)) => progressed = true,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    });
    ended.await;
}

/// The most plaintext that one TLS 1.3 record holds: 16 KiB.
const RECORD_BYTES: usize = 16 * 1024;
/// How long [`LazyFlush`] keeps written bytes before it flushes them.
const FLUSH_AFTER: Duration = Duration::from_millis(2);

/// The connection under `yamux` of [`RawClient::connect_tcp_batched`]. `yamux`
/// flushes its connection after every frame it writes; this flushes for real
/// once [`FLUSH_AFTER`] has passed since the first byte not yet flushed, and
/// answers the earlier flushes at once. A timer wakes the task that drives the
/// connection, whose next flush then sends the bytes, so no byte waits longer
/// than [`FLUSH_AFTER`]. Closing flushes at once. The bytes wait in a buffer of
/// one TLS record, because the TLS stream seals and sends every write by itself.
struct LazyFlush<C> {
    inner: BufWriter<C>,
    /// Whether bytes were written since the last flush that reached `inner`.
    unflushed: bool,
    /// When the bytes not yet flushed are flushed.
    due: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<C: AsyncRead + Unpin> AsyncRead for LazyFlush<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for LazyFlush<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.unflushed |= written > 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.unflushed {
            return Poll::Ready(Ok(()));
        }
        let due = this
            .due
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(FLUSH_AFTER)));
        if due.as_mut().poll(cx).is_pending() {
            // Not yet: the timer wakes this task, and its next flush sends.
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        this.unflushed = false;
        this.due = None;
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

/// The `yamux` upgrade of [`RawClient::connect_tcp_batched`]: the same protocol
/// and configuration, over a [`LazyFlush`] of the authenticated connection.
#[derive(Clone)]
struct LazyFlushYamux(yamux::Config);

impl LazyFlushYamux {
    fn wrap<C: AsyncWrite>(io: C) -> LazyFlush<C> {
        LazyFlush {
            inner: BufWriter::with_capacity(RECORD_BYTES, io),
            unflushed: false,
            due: None,
        }
    }
}

impl UpgradeInfo for LazyFlushYamux {
    type Info = <yamux::Config as UpgradeInfo>::Info;
    type InfoIter = <yamux::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.0.protocol_info()
    }
}

impl<C> OutboundConnectionUpgrade<C> for LazyFlushYamux
where
    C: AsyncWrite,
    yamux::Config: OutboundConnectionUpgrade<LazyFlush<C>>,
{
    type Output = <yamux::Config as OutboundConnectionUpgrade<LazyFlush<C>>>::Output;
    type Error = <yamux::Config as OutboundConnectionUpgrade<LazyFlush<C>>>::Error;
    type Future = <yamux::Config as OutboundConnectionUpgrade<LazyFlush<C>>>::Future;

    fn upgrade_outbound(self, io: C, info: Self::Info) -> Self::Future {
        self.0.upgrade_outbound(Self::wrap(io), info)
    }
}

impl<C> InboundConnectionUpgrade<C> for LazyFlushYamux
where
    C: AsyncWrite,
    yamux::Config: InboundConnectionUpgrade<LazyFlush<C>>,
{
    type Output = <yamux::Config as InboundConnectionUpgrade<LazyFlush<C>>>::Output;
    type Error = <yamux::Config as InboundConnectionUpgrade<LazyFlush<C>>>::Error;
    type Future = <yamux::Config as InboundConnectionUpgrade<LazyFlush<C>>>::Future;

    fn upgrade_inbound(self, io: C, info: Self::Info) -> Self::Future {
        self.0.upgrade_inbound(Self::wrap(io), info)
    }
}

/// One line of multistream-select: its length (one byte, as the lines here are
/// short), the text and a newline.
pub(crate) fn line(text: &str) -> Vec<u8> {
    let mut bytes = vec![u8::try_from(text.len() + 1).unwrap()];
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(b'\n');
    bytes
}

/// Sends `request` on `stream` as a node reads it (multistream-select for
/// `protocol`, then the request bytes, then the end of the stream) and returns
/// the answer. `Err` is a stream that ended or answered something else.
pub async fn ask(
    stream: SubstreamBox,
    protocol: &StreamProtocol,
    request: &Request,
) -> io::Result<Response> {
    let request = request.encode().map_err(io::Error::other)?;
    let answer = exchange(stream, protocol, &request).await?;
    Response::decode(&answer).map_err(io::Error::other)
}

/// Sends the bytes of a request like [`ask`], whatever they hold, and returns the
/// bytes of the answer.
pub async fn exchange(
    mut stream: SubstreamBox,
    protocol: &StreamProtocol,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    let mut header = line("/multistream/1.0.0");
    header.extend(line(protocol.as_ref()));
    let mut sent = header.clone();
    sent.extend_from_slice(request);
    stream.write_all(&sent).await?;
    stream.close().await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    // The listener says the header and the protocol back, then answers.
    answer
        .strip_prefix(header.as_slice())
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no protocol agreement"))
}

/// Whether the node refuses `protocol` on `stream`: the listener answers the
/// multistream header and then `na`. `Err` is a stream that ended first.
pub async fn is_refused(mut stream: SubstreamBox, protocol: &str) -> io::Result<bool> {
    let mut sent = line("/multistream/1.0.0");
    sent.extend(line(protocol));
    stream.write_all(&sent).await?;
    stream.flush().await?;
    let header = line("/multistream/1.0.0");
    let mut said = vec![0_u8; header.len()];
    stream.read_exact(&mut said).await?;
    if said != header {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no multistream header",
        ));
    }
    // The refusal is the line `na`: length 3, the text and the newline.
    let mut next = [0_u8; 4];
    stream.read_exact(&mut next).await?;
    Ok(next == *b"\x03na\n")
}

/// Writes the multistream header on `stream` and then asks `ls` again and again,
/// one byte per write, so that every byte is a frame of its own, for as long as
/// the stream takes them; reads nothing. The node answers each `ls` with its
/// protocols until the answers fill the receive window of this client (which
/// never reads them), and its write blocks: the node stops reading the stream,
/// and the bytes this client still sends wait in the receive buffer of the node
/// until the credit of the stream is spent, where the next write waits.
///
/// `written` counts the bytes written so far, and `credit_spent` is told once,
/// when `written` reaches `credit`. Returns the bytes written when the stream
/// refused one (the node closed it, or the connection); a caller that is done
/// drops the task instead.
pub async fn flood_one_byte_frames(
    mut stream: SubstreamBox,
    written: Arc<AtomicUsize>,
    credit: usize,
    credit_spent: mpsc::UnboundedSender<()>,
) -> usize {
    let header = line("/multistream/1.0.0");
    let ask_for_the_list = line("ls");
    for byte in header.iter().chain(ask_for_the_list.iter().cycle()) {
        if !matches!(stream.write(std::slice::from_ref(byte)).await, Ok(1)) {
            break;
        }
        if written.fetch_add(1, Ordering::Relaxed) + 1 == credit {
            let _ = credit_spent.send(());
        }
    }
    written.load(Ordering::Relaxed)
}
