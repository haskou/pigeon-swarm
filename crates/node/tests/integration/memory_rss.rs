// SPDX-License-Identifier: AGPL-3.0-only
//! The resident memory of a `pigeon-node` process under the worst cases of
//! `/pigeon/mailbox/1` that the byte budgets allow, against the bound stated in
//! ADR 0021 section 2.14 ("Memory bound of `/pigeon/mailbox/1`"). Not run with
//! the suite: the first test opens 512 connections and about 8 000 streams, so
//! both are run on demand, in release, on the machine whose figures the ADR
//! names:
//!
//! `./dev cargo test --release -p pigeon-node --test integration -- rss_ --ignored --nocapture`
//!
//! The figure is the peak (`VmHWM`) of the node process, read from
//! `/proc/<pid>/status`; where that file has no such line the test fails with a
//! message that says so, never passes without a number.
//!
//! **Put side** (`rss_stays_under_the_stated_bound_at_512_connections`): 512
//! clients on one address each open 16 streams (the stream cap) that carry a
//! full-size `Put` less one byte and never end, so the node holds the read
//! reserve of every stream the budget admits and the bytes behind it; a second
//! group sends a request past the cap and closes, which is read up to `cap + 1`
//! bytes and refused, and gives its reserve back. The bound it is held to is the
//! terms this pattern exercises (`put_side_bound`): the transport windows of the
//! streams of one wave of clients that the node has not yet refused, and not the
//! directory term of the ADR, which this pattern does not fill. The same
//! pattern with no budget would hold 8 064 streams of about 262 KiB, about
//! 2 GiB, which is over that bound, so a node without the read budget fails this
//! test.
//!
//! **`Get` side** (`rss_per_reserved_answer_byte_with_stalled_readers`): seven
//! clients on one address each open 16 streams (the stream cap) that carry a
//! signed `Get` of a mailbox with 1 MiB of blobs and never read the answer, so
//! the node holds every answer, encoded, for as long as the write is stuck on
//! the transport window of the stream. That is the response reserve of one
//! source prefix at its share, and the figure is the growth of the peak per
//! reserved byte.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use common::{
    NodeProcess, TestClient, WAIT,
    mailbox_owner::{Owner, register_request},
    peer_of, unix_ms,
};
use libp2p::{
    StreamProtocol, SwarmBuilder,
    futures::{
        AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _,
        future::join_all,
    },
    noise,
    request_response::{self, Message, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_net::mailbox_v1::protocol;
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, Request, Response,
    limits::{MAX_BLOB_BYTES, MAX_GET_RESPONSE_BLOB_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES},
};
use tokio::task::JoinSet;

/// Connections the node admits, and streams it admits on each (the defaults).
const CONNECTIONS: usize = 512;
const STREAMS_PER_CONNECTION: usize = 16;
/// Handshakes the node holds at once is 128; waves of this many stay under it.
const WAVE: usize = 64;
/// The bytes of one stalled request: a full-size `Put` less one byte, so the
/// node is still reading when the client stops writing.
const STALLED_BYTES: usize = MAX_REQUEST_BYTES - 1;
/// The bytes of a request past the cap, which the node reads `cap + 1` of.
const PAST_THE_CAP_BYTES: usize = MAX_REQUEST_BYTES + 64 * 1024;
/// The default read budget in bytes (`--mailbox-read-budget-mib`).
const READ_BUDGET: usize = 128 << 20;
/// What a process holds besides the terms of the bound: the runtime, the
/// database, the code. A margin, not a measurement.
const BASELINE: usize = 64 << 20;

/// A request of `len` zero bytes that, when `finish` is false, never ends: the
/// stream stays open after the last byte.
#[derive(Debug, Clone, Copy)]
struct FillCodec {
    len: usize,
    finish: bool,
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
        // In pieces, so that a stream the node has stopped reading fails the
        // write instead of filling a buffer of this process.
        let piece = [0_u8; 16 * 1024];
        let mut left = self.len;
        while left > 0 {
            let now = left.min(piece.len());
            io.write_all(&piece[..now]).await?;
            left -= now;
        }
        io.flush().await?;
        if self.finish {
            return io.close().await;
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
/// and its streams are opened, so a caller can count connections.
async fn client(node: libp2p::Multiaddr, codec: FillCodec, streams: usize) -> io::Result<()> {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(io::Error::other)?
        .with_behaviour(|_| {
            request_response::Behaviour::with_codec(
                codec,
                [(protocol(), ProtocolSupport::Outbound)],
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
    for _ in 0..streams {
        swarm.behaviour_mut().send_request(&peer, ());
    }
    // Keep driving the swarm: the streams only write while it is polled.
    loop {
        swarm.select_next_some().await;
    }
}

/// The peak resident memory of process `pid` in bytes (`VmHWM`).
fn peak_resident_bytes(pid: u32) -> usize {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("cannot read /proc/<pid>/status: this test needs Linux");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("/proc/<pid>/status has no VmHWM line: cannot measure the peak");
    let kib: usize = line
        .split_whitespace()
        .nth(1)
        .and_then(|number| number.parse().ok())
        .expect("a VmHWM line of the form `VmHWM: <number> kB`");
    kib * 1024
}

/// The bound of ADR 0021 section 2.14, in bytes, for the Put-side pattern: only
/// the terms this pattern exercises. Two read budgets (a read buffer grows by
/// doubling, so the memory behind a reserve is at most twice the reserve), the
/// inline refusals, the decode copies, the wave term and the baseline. The wave
/// term is the yamux windows of the refused streams in flight: the node drops a
/// refused stream after its first byte, so the windows of the 8 064 streams are
/// not held together, but one wave of clients (`WAVE` connections of
/// `STREAMS_PER_CONNECTION` streams, 256 KiB of credit each) is, 256 MiB. Not in
/// it: `SB` (no answer is built) and the directory term (no directory stream is
/// opened). The same pattern with no read budget holds `CONNECTIONS x
/// STREAMS_PER_CONNECTION x` about 262 KiB, about 2 GiB, so this bound, about
/// 592 MiB, sits below what a node without the budget reaches
/// (`unbudgeted_put_side_bytes`).
fn put_side_bound() -> usize {
    let inline_refusals = CONNECTIONS * STREAMS_PER_CONNECTION * 56;
    let decode_copies = 64 * MAX_REQUEST_BYTES;
    let wave_windows = WAVE * STREAMS_PER_CONNECTION * (256 << 10);
    2 * READ_BUDGET + inline_refusals + decode_copies + wave_windows + BASELINE
}

/// What the Put-side pattern holds when no budget refuses a stream: every
/// stream keeps the bytes it wrote, at most one stalled request each.
const fn unbudgeted_put_side_bytes() -> usize {
    CONNECTIONS * STREAMS_PER_CONNECTION * STALLED_BYTES
}

#[ignore = "opens 512 connections and about 8 000 streams; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_stays_under_the_stated_bound_at_512_connections() {
    let dir = private_tempdir().unwrap();
    // One address, so the prefix limits are raised to the connection limit: the
    // test is about the memory of 512 connections, not about who may open them.
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--max-incoming-per-prefix",
            "512",
            "--max-connections-per-peer",
            "512",
        ],
    );
    let address = node.listen_addr("/tcp/");
    let before = peak_resident_bytes(node.pid());

    let stalled = FillCodec {
        len: STALLED_BYTES,
        finish: false,
    };
    let past_the_cap = FillCodec {
        len: PAST_THE_CAP_BYTES,
        finish: true,
    };
    let mut clients = JoinSet::new();
    // 504 clients stall full-size requests; 8 send one request past the cap on
    // each of their streams, which the node reads `cap + 1` bytes of and refuses.
    for wave in 0..CONNECTIONS / WAVE {
        for slot in 0..WAVE {
            let codec = if wave == 0 && slot < 8 {
                past_the_cap
            } else {
                stalled
            };
            clients.spawn(client(address.clone(), codec, STREAMS_PER_CONNECTION));
        }
        // The node holds a wave before the next one is dialled: 128 handshakes
        // is the pool.
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    // Let every stream write its bytes and the node read them.
    tokio::time::sleep(WAIT / 2).await;

    let peak = peak_resident_bytes(node.pid());
    let bound = put_side_bound();
    println!(
        "VmHWM of the node: before {before} B, after {peak} B ({} MiB); the bound of this pattern is {bound} B ({} MiB); \
         the same pattern with no budget would hold {} MiB",
        peak >> 20,
        bound >> 20,
        unbudgeted_put_side_bytes() >> 20,
    );
    assert!(
        bound < unbudgeted_put_side_bytes(),
        "the bound must sit below what the pattern holds without the budget, or it proves nothing"
    );
    assert!(
        peak < bound,
        "the node's peak resident memory {peak} B is over the stated bound {bound} B"
    );
    clients.abort_all();
}

/// Clients that hold `Get` answers on one address, each on a connection of its
/// own with `STREAMS_PER_CONNECTION` streams.
const HOLDERS: usize = 7;
/// `--mailbox-response-budget-mib` of the `Get` test: the share of one source
/// prefix is an eighth of it, 128 MiB, which holds 127 largest answers; the
/// holders reserve `HOLDERS x STREAMS_PER_CONNECTION` = 112 of them.
const GET_TEST_RESPONSE_BUDGET_MIB: &str = "1024";
/// The most the growth of the peak may be per reserved byte, as a fraction: 3/2.
/// An answer is held once, as its encoded bytes, which are the reserve; the rest
/// is the allocator and the transient copy of an encode in progress. A factor of
/// 2 or more would mean the answer is held twice, so the limit sits strictly
/// between 1 and 2. The figure is printed, and the ADR records it.
const MOST_GROWTH_NUMERATOR: usize = 3;
const MOST_GROWTH_DENOMINATOR: usize = 2;

/// A client codec that sends raw encoded requests and, once `holding` is set,
/// never reads the answer to the ones it sends after: the stream stays open
/// and the node's write of the answer stalls on the transport window of the
/// stream. Before that it reads the whole (small) answer, so a challenge can be
/// asked and read by the identity that then sends the `Get` it signs.
#[derive(Debug, Clone)]
struct HoldCodec {
    holding: Arc<AtomicBool>,
}

impl request_response::Codec for HoldCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    fn read_request<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send
    where
        T: AsyncRead + Unpin + Send,
    {
        // Never called: this client only writes requests.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        if self.holding.load(Ordering::Acquire) {
            return std::future::pending().await;
        }
        let mut answer = Vec::new();
        io.take(1024).read_to_end(&mut answer).await?;
        Ok(answer)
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

    fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Never called: this client only writes requests.
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }
}

/// One holder: after `delay` it connects to `node`, asks `STREAMS_PER_CONNECTION`
/// challenges for the mailbox of `owner`, reads their nonces, then sends a
/// signed `Get` for each and never reads the answers. Runs until it is dropped.
/// The delay keeps the holders apart, so the 32 read slots of the node are never
/// taken by one burst of everybody's `Get`.
async fn get_holder(node: libp2p::Multiaddr, owner: &Owner, delay: Duration) -> io::Result<()> {
    tokio::time::sleep(delay).await;
    let holding = Arc::new(AtomicBool::new(false));
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(io::Error::other)?
        .with_behaviour(|_| {
            request_response::Behaviour::with_codec(
                HoldCodec {
                    holding: Arc::clone(&holding),
                },
                [(protocol(), ProtocolSupport::Outbound)],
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
    let challenge = Request::Challenge(ChallengeRequest::MailboxRead(owner.id()))
        .encode()
        .map_err(io::Error::other)?;
    for _ in 0..STREAMS_PER_CONNECTION {
        swarm.behaviour_mut().send_request(&peer, challenge.clone());
    }
    let mut nonces = Vec::new();
    while nonces.len() < STREAMS_PER_CONNECTION {
        if let SwarmEvent::Behaviour(request_response::Event::Message {
            message: Message::Response { response, .. },
            ..
        }) = swarm.select_next_some().await
            && let Ok(Response::Challenge { nonce }) = Response::decode(&response)
        {
            nonces.push(nonce);
        }
    }
    holding.store(true, Ordering::Release);
    for nonce in nonces {
        let get = owner.get(&peer, nonce).encode().map_err(io::Error::other)?;
        swarm.behaviour_mut().send_request(&peer, get);
    }
    // Keep driving the swarm: the streams only write while it is polled.
    loop {
        swarm.select_next_some().await;
    }
}

#[ignore = "opens 8 connections and holds 112 answers of 1 MiB; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_per_reserved_answer_byte_with_stalled_readers() {
    let dir = private_tempdir().unwrap();
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--allow-new-mailboxes",
            "--max-mailboxes",
            "4",
            "--mailbox-response-budget-mib",
            GET_TEST_RESPONSE_BUDGET_MIB,
            // A holder sends 16 challenges and then 16 `Get`s on one connection:
            // 32 requests, over the default burst of 20 at 10 a second.
            "--request-burst",
            "32",
        ],
    );
    let address = node.listen_addr("/tcp/");

    // A mailbox that holds 1 MiB of blobs, so a `Get` answers with the largest
    // answer: four blobs of the largest size, each different.
    let owner = Owner::new();
    let mut setup = TestClient::new();
    let peer = setup.connect(&address).await;
    assert_eq!(
        setup
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    for fill in 1..=u8::try_from(MAX_GET_RESPONSE_BLOB_BYTES / MAX_BLOB_BYTES).unwrap() {
        let put = owner.put(&vec![fill; MAX_BLOB_BYTES], unix_ms());
        assert_eq!(
            setup.request_v1(peer, Request::Put(put)).await.unwrap(),
            Response::Put,
            "the mailbox must hold 1 MiB of blobs for the answers to be the largest"
        );
    }
    let before = peak_resident_bytes(node.pid());

    let reserved = HOLDERS * STREAMS_PER_CONNECTION * MAX_RESPONSE_BYTES;
    let holders = join_all((0..HOLDERS).map(|index| {
        get_holder(
            address.clone(),
            &owner,
            Duration::from_secs(2 * u64::try_from(index).unwrap()),
        )
    }));
    let measure = async {
        // The last holder starts after 2 x (HOLDERS - 1) s; let its streams open
        // and the node build and encode every answer.
        tokio::time::sleep(Duration::from_secs(2 * u64::try_from(HOLDERS).unwrap()) + WAIT / 2)
            .await;
        peak_resident_bytes(node.pid())
    };
    let peak = tokio::select! {
        results = holders => panic!("a holder ended before the measurement: {results:?}"),
        peak = measure => peak,
    };

    let growth = peak.saturating_sub(before);
    println!(
        "VmHWM of the node: before {before} B, after {peak} B; growth {} MiB for {} MiB of response reserve \
         ({} answers of {MAX_RESPONSE_BYTES} B), {} % of the reserve",
        growth >> 20,
        reserved >> 20,
        HOLDERS * STREAMS_PER_CONNECTION,
        growth * 100 / reserved,
    );
    assert!(
        growth >= reserved / 2,
        "the node grew {growth} B for {reserved} B of response reserve: the stalled Gets did not hold their answers"
    );
    assert!(
        growth * MOST_GROWTH_DENOMINATOR < reserved * MOST_GROWTH_NUMERATOR,
        "the node grew {growth} B for {reserved} B of response reserve: not under {MOST_GROWTH_NUMERATOR}/{MOST_GROWTH_DENOMINATOR} x"
    );
}
