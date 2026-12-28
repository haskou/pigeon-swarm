// SPDX-License-Identifier: AGPL-3.0-only
//! The clients of the fills: a request of zero bytes on every stream of a
//! connection, and the wait until every write of a fill is over.

use super::{CONNECTIONS, STREAMS_PER_CONNECTION, WAVE};
use crate::common::peer_of;

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use libp2p::{
    StreamProtocol, SwarmBuilder,
    futures::{AsyncRead, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, tls, yamux,
};
use pigeon_net::{directory::codec::protocol as directory_protocol, mailbox_v1::protocol};
use tokio::task::JoinSet;

/// How long every write of a fill may take: a guard against a hang, not a pace
/// (about 8 000 streams of up to 64 KiB each on one machine take seconds).
const WRITES_WITHIN: Duration = Duration::from_secs(120);
/// How long a piece of a write may make no progress before the stream counts as
/// parked: it waits on the transport window of the node, which the node does not
/// open again (a stalled stream, or one over the read budget), not on this
/// process. Far over any pause of a worker thread of this test.
const PARKED_AFTER: Duration = Duration::from_secs(5);
/// How long a wave of clients may take to connect: a guard against a hang, not a
/// pace (the node admits the handshakes of one whole wave at once).
const WAVE_WITHIN: Duration = Duration::from_secs(30);
/// How long the node may take to read what the clients delivered: a guard against
/// a hang, not a pace.
const READ_WITHIN: Duration = Duration::from_secs(30);
/// The time between two looks at the receive queues of the node.
const READ_LOOK: Duration = Duration::from_millis(100);
/// A request of `len` zero bytes that, when `finish` is false, never ends: the
/// stream stays open after the last byte.
#[derive(Debug, Clone)]
pub(super) struct FillCodec {
    pub(super) len: usize,
    pub(super) finish: bool,
    /// The first byte of the request: zero for the mailbox, whose first byte
    /// does not name a cap, and the tag of a request of the directory, whose
    /// first byte does (a byte that starts no request is refused at once).
    pub(super) first_byte: u8,
    /// Whether the request goes to `/pigeon/directory/0` instead of
    /// `/pigeon/mailbox/1`.
    pub(super) directory: bool,
    /// How many writes of the clients that share this counter are settled: each
    /// one that wrote its bytes (and closed, when `finish`), failed, or is parked
    /// on the window of the node (`PARKED_AFTER`). A stalled stream that fills
    /// its window settles by parking; the node never reads it, so its write has no
    /// other end. A codec built with `..other.clone()` shares the counter of
    /// `other`.
    pub(super) finished: Arc<AtomicUsize>,
}

impl FillCodec {
    fn protocol(&self) -> StreamProtocol {
        if self.directory {
            directory_protocol()
        } else {
            protocol()
        }
    }
}

impl FillCodec {
    /// Counts this write as settled, once: `settled` tells whether it was.
    fn settle(&self, settled: &mut bool) {
        if !*settled {
            *settled = true;
            self.finished.fetch_add(1, Ordering::Release);
        }
    }

    /// Writes the request and, when `finish`, closes the stream after it. A piece
    /// that waits longer than `PARKED_AFTER` settles the write and goes on waiting.
    async fn write_bytes<T>(&self, io: &mut T, settled: &mut bool) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // In pieces, so that a stream whose window the node does not open again
        // is seen to wait. On the heap, so the future of the write stays small.
        let mut piece = vec![0_u8; 16 * 1024];
        piece[0] = self.first_byte;
        let mut left = self.len;
        while left > 0 {
            let now = left.min(piece.len());
            let write = io.write_all(&piece[..now]);
            tokio::pin!(write);
            if let Ok(written) = tokio::time::timeout(PARKED_AFTER, &mut write).await {
                written?;
            } else {
                self.settle(settled);
                write.await?;
            }
            piece[0] = 0;
            left -= now;
        }
        io.flush().await?;
        if self.finish {
            return io.close().await;
        }
        Ok(())
    }
}

impl request_response::Codec for FillCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Never called: this client only writes a request.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn read_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Not needed: the stream is held or refused, and nothing is awaited.
        std::future::ready(Ok(()))
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let mut settled = false;
        let outcome = self.write_bytes(io, &mut settled).await;
        // Counted whether it worked or not: the node refuses some streams, and
        // their failed writes are as settled as the ones that held.
        self.settle(&mut settled);
        outcome?;
        if self.finish {
            return Ok(());
        }
        std::future::pending().await
    }

    fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        (): (),
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Never called: this client only writes a request.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }
}

/// One client: connects to `node`, opens `streams` requests of `codec` and
/// keeps its connection until the task is aborted. Returns once it is connected
/// and its streams are opened, so a caller can count connections. It adds one to
/// `connected` once its handshake with the node is done.
async fn client(
    node: libp2p::Multiaddr,
    codec: FillCodec,
    streams: usize,
    connected: Arc<AtomicUsize>,
) -> io::Result<()> {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            tls::Config::new,
            yamux::Config::default,
        )
        .map_err(io::Error::other)?
        .with_behaviour(|_| {
            let protocol = codec.protocol();
            request_response::Behaviour::with_codec(
                codec,
                [(protocol, ProtocolSupport::Outbound)],
                request_response::Config::default()
                    .with_max_concurrent_streams(99)
                    .with_request_timeout(Duration::from_secs(300)),
            )
        })
        .map_err(io::Error::other)?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(300)))
        .build();
    let peer = peer_of(&node);
    swarm.dial(node).map_err(io::Error::other)?;
    loop {
        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = swarm.select_next_some().await
            && peer_id == peer
        {
            break;
        }
    }
    connected.fetch_add(1, Ordering::Release);
    for _ in 0..streams {
        swarm.behaviour_mut().send_request(&peer, ());
    }
    // Keep driving the swarm: the streams only write while it is polled.
    loop {
        swarm.select_next_some().await;
    }
}

/// Fills a node with the Put-side pattern: 504 clients that stall `stalled` on
/// every one of their streams and 8 that send `past_the_cap` on each of theirs,
/// in waves, and waits for every stream to settle its write (finished, failed or parked). The two
/// codecs share one counter of finished writes (`past_the_cap` is built with
/// `..stalled.clone()`). The clients stay connected for as long as the returned
/// set lives.
pub(super) async fn fill_the_node(
    address: &libp2p::Multiaddr,
    stalled: FillCodec,
    past_the_cap: FillCodec,
) -> JoinSet<io::Result<()>> {
    let finished = Arc::clone(&stalled.finished);
    let mut clients = JoinSet::new();
    let connected = Arc::new(AtomicUsize::new(0));
    // 504 clients stall full-size requests; 8 send one request past the cap on
    // each of their streams, which the node reads `cap + 1` bytes of and refuses.
    for wave in 0..CONNECTIONS / WAVE {
        for slot in 0..WAVE {
            let codec = if wave == 0 && slot < 8 {
                past_the_cap.clone()
            } else {
                stalled.clone()
            };
            clients.spawn(client(
                address.clone(),
                codec,
                STREAMS_PER_CONNECTION,
                Arc::clone(&connected),
            ));
        }
        // The node holds a wave before the next one is dialled: one address may hold
        // the handshakes of one wave, which is over when its clients are connected.
        wait_for_the_wave(&connected, (wave + 1) * WAVE, &mut clients).await;
    }
    wait_for_every_write(&finished, &mut clients).await;
    // The last bytes written may still sit in a socket buffer of the node.
    wait_until_the_node_has_read(address, &mut clients).await;
    clients
}

/// Waits until `connected` counts `expected` clients that finished their handshake.
/// Panics with the count reached after [`WAVE_WITHIN`], and at once if a client
/// ended (a client runs until it is aborted, so one that ends has failed).
async fn wait_for_the_wave(
    connected: &AtomicUsize,
    expected: usize,
    clients: &mut JoinSet<io::Result<()>>,
) {
    let started = Instant::now();
    loop {
        let count = connected.load(Ordering::Acquire);
        if count >= expected {
            return;
        }
        if let Some(ended) = clients.try_join_next() {
            panic!("a client ended with {count} of {expected} connected: {ended:?}");
        }
        assert!(
            started.elapsed() < WAVE_WITHIN,
            "after {WAVE_WITHIN:?}, {count} of {expected} clients were connected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The bytes that the sockets of the node (the ones bound to `port`) hold in
/// their receive queues: delivered by the clients, not yet read by the node.
/// Read from `/proc/net/tcp`, which the node's process shares with the test.
fn unread_by_the_node(port: u16) -> usize {
    let table = std::fs::read_to_string("/proc/net/tcp")
        .expect("cannot read /proc/net/tcp: this test needs Linux");
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let local = fields.next()?;
            let queues = fields.nth(2)?;
            let local_port = u16::from_str_radix(local.split_once(':')?.1, 16).ok()?;
            let unread = queues.split_once(':')?.1;
            (local_port == port).then(|| usize::from_str_radix(unread, 16).ok())?
        })
        .sum()
}

/// Waits until the node has read what the clients delivered: its sockets hold no
/// unread byte on two looks [`READ_LOOK`] apart. A guard against a hang, not a
/// pace: it panics with the bytes left after [`READ_WITHIN`], and at once if a
/// client ended.
async fn wait_until_the_node_has_read(
    address: &libp2p::Multiaddr,
    clients: &mut JoinSet<io::Result<()>>,
) {
    let port = address
        .iter()
        .find_map(|part| match part {
            libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("the node address has a TCP port");
    let started = Instant::now();
    let mut quiet = 0;
    while quiet < 2 {
        let unread = unread_by_the_node(port);
        if unread == 0 {
            quiet += 1;
        } else {
            quiet = 0;
        }
        if let Some(ended) = clients.try_join_next() {
            panic!("a client ended with {unread} B unread by the node: {ended:?}");
        }
        assert!(
            started.elapsed() < READ_WITHIN,
            "after {READ_WITHIN:?}, the node still holds {unread} B unread in its sockets"
        );
        tokio::time::sleep(READ_LOOK).await;
    }
}

/// Waits until `finished` counts every stream of every client. A guard against
/// a hang, not a pace: it panics with the count reached, and at once if a client
/// ended (a client runs until it is aborted, so one that ends has failed).
async fn wait_for_every_write(finished: &AtomicUsize, clients: &mut JoinSet<io::Result<()>>) {
    const EVERY_WRITE: usize = CONNECTIONS * STREAMS_PER_CONNECTION;
    let started = Instant::now();
    loop {
        let count = finished.load(Ordering::Acquire);
        if count >= EVERY_WRITE {
            return;
        }
        if let Some(ended) = clients.try_join_next() {
            panic!(
                "a client ended after {:?}, with {count} of {EVERY_WRITE} writes settled: {ended:?}",
                started.elapsed()
            );
        }
        assert!(
            started.elapsed() < WRITES_WITHIN,
            "after {WRITES_WITHIN:?}, {count} of {EVERY_WRITE} writes were settled; {} clients are alive",
            clients.len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
