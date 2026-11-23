// SPDX-License-Identifier: AGPL-3.0-only
//! Memory bounds of the vendored `yamux` 0.14.1 (`vendor/yamux`, `PIGEON-PATCH.md`).
//!
//! Two changes of the vendored crate are pinned here, driven with raw frames from a
//! scripted peer (SL-HOLD-PS1216, F1 and F2 of SL-HOLD-PS1215):
//!
//! * Rule Y-C, chunk coalescing: a peer that sends 1-byte data frames on a stream nobody
//!   reads must not make the node keep one `Chunk` and one heap block per frame (about 64
//!   times the stream credit).
//! * Rule Y-W, the connection window: `set_max_num_streams` and `Config::default` leave no
//!   room above the 256 KiB credit, so RTT-driven auto-tuning never grows a stream window.
//!
//! Held bytes are measured as the growth of the resident set (`VmRSS`) of this process and
//! not with a counting global allocator: a `GlobalAlloc` needs `unsafe`, which the workspace
//! forbids in `pigeon-node` (`unsafe_code = "forbid"`, ADR 0004 section 11). The chunk
//! structure is also checked exactly, through the `futures::Stream` face of `yamux::Stream`,
//! which yields one packet per held chunk. The tests share one process-wide resident set, so
//! they take a lock; run them with `nextest` (one process per test) for the cleanest numbers.
//!
//! Bound (derivation in `PIGEON-PATCH.md`): with `W` the stream credit and `C` the coalescing
//! size, a stream holds at most `3W + 14 880` bytes, and at most `2W + 14 880` bytes when it
//! was never read. Without the coalescing the same traffic holds about `64 W`.
//!
//! Proof split (SL-RULE-PS1216 R3). These tests pin the order of magnitude (`VmRSS` growth
//! within 1 MiB of slack) and the exact structure of a never-read stream (at most 34 chunks of
//! at most 16 KiB). The exact figure `H` of 801 312 bytes, and the window term of ADR 0021
//! section 2.14 built on it (1.15 GiB at the defaults), rest on the derivation and on the sha256
//! row of `vendor/yamux` in `tools/guards/src/rules.rs`, which sends any change of `chunks.rs` or
//! `lib.rs` to review. A
//! regression that stays under `H` plus the slack (a merged `Vec` at four times its length)
//! passes the `VmRSS` check; it needs an edit under `vendor/yamux`, which the guard refuses.
//!
//! `VmRSS` growth of the unpatched mutants against the allowed bound plus slack, each killed by
//! its named test: Y1 (no coalescing) 16 789 504 B against 1 587 744 B (`H0` plus 1 MiB); Y2
//! (merge test on the unread length) 8 290 304 B against 1 849 888 B (`H` plus 1 MiB).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, StreamExt};
use tokio::{
    sync::{MutexGuard, mpsc},
    task::JoinHandle,
    time,
};
use yamux::{Config, Connection, Mode, Stream};

const KIB: usize = 1024;

/// `W`: the credit of a stream, `yamux::DEFAULT_CREDIT` (256 KiB by the yamux specification).
const STREAM_CREDIT: usize = yamux::DEFAULT_CREDIT as usize;
/// `C`: a body is merged into the tail chunk while the whole chunk stays within this size,
/// the frame size an honest yamux sender uses (`DEFAULT_SPLIT_SEND_SIZE`).
const COALESCE_LIMIT: usize = 16 * KIB;
/// Fixed overhead of a stream buffer: 64 queue slots of 32 B, 34 allocator headers of 16 B
/// and the page rounding of 3 large blocks (`PIGEON-PATCH.md`).
const BUFFER_OVERHEAD: usize = 2_048 + 544 + 12_288;
/// `H0`: the bound for a stream that was never read.
const HELD_BOUND_NEVER_READ: usize = 2 * STREAM_CREDIT + BUFFER_OVERHEAD;
/// `H`: the bound for any stream.
const HELD_BOUND: usize = 3 * STREAM_CREDIT + BUFFER_OVERHEAD;
/// `2W / C + 2`: at most this many chunks, because two neighbours hold more than `C` unread
/// bytes or they would have merged.
const CHUNK_COUNT_BOUND: usize = 2 * STREAM_CREDIT / COALESCE_LIMIT + 2;
/// Noise of the resident-set measurement (runtime, pipes, allocator state), far below the
/// 16 MiB that unmerged 1-byte frames hold.
const MEASUREMENT_SLACK: usize = 1024 * KIB;

const HEADER_SIZE: usize = 12;
const TAG_DATA: u8 = 0;
const TAG_WINDOW_UPDATE: u8 = 1;
const TAG_PING: u8 = 2;
const FLAG_SYN: u16 = 1;
const FLAG_ACK: u16 = 2;
/// The stream the scripted peer opens (the client side uses odd identifiers).
const STREAM_ID: u32 = 1;
const WAIT_LIMIT: Duration = Duration::from_secs(30);

/// Serialises the tests of this file: they compare the resident set of one process.
static PROCESS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn process_lock() -> MutexGuard<'static, ()> {
    PROCESS_LOCK.lock().await
}

/// Runs `future` and fails the test instead of hanging when it takes longer than [`WAIT_LIMIT`].
async fn within<T>(future: impl Future<Output = T>) -> T {
    time::timeout(WAIT_LIMIT, future)
        .await
        .expect("the scripted exchange did not finish in time")
}

/// The resident set of this process in bytes (`VmRSS` of `/proc/self/status`).
fn resident_bytes() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let kib: usize = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse().ok())
        .expect("VmRSS line in /proc/self/status");
    kib * KIB
}

/// Byte `index` of the test pattern, so a reordered or lost byte shows up.
fn pattern(index: usize) -> u8 {
    u8::try_from(index % 251).expect("a value below 251 fits a byte")
}

fn pattern_bytes(start: usize, length: usize) -> Vec<u8> {
    (start..start + length).map(pattern).collect()
}

// ---- an in-memory byte pipe the connection under test reads and writes ----

#[derive(Default)]
struct PipeState {
    bytes: VecDeque<u8>,
    reader: Option<Waker>,
}

#[derive(Clone, Default)]
struct Pipe(Arc<Mutex<PipeState>>);

impl Pipe {
    fn unread_len(&self) -> usize {
        self.0.lock().expect("pipe lock").bytes.len()
    }

    fn push(&self, bytes: &[u8]) {
        let mut state = self.0.lock().expect("pipe lock");
        state.bytes.extend(bytes);
        if let Some(waker) = state.reader.take() {
            waker.wake();
        }
    }

    fn take_all(&self) -> Vec<u8> {
        self.0.lock().expect("pipe lock").bytes.drain(..).collect()
    }
}

/// The socket of the connection under test: reads one pipe, writes the other.
struct Socket {
    incoming: Pipe,
    outgoing: Pipe,
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.incoming.0.lock().expect("pipe lock");
        if state.bytes.is_empty() {
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = buf.len().min(state.bytes.len());
        for (slot, byte) in buf.iter_mut().zip(state.bytes.drain(..count)) {
            *slot = byte;
        }
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.outgoing.push(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---- the scripted peer ----

fn header(tag: u8, flags: u16, stream_id: u32, length: u32) -> [u8; HEADER_SIZE] {
    let mut bytes = [0_u8; HEADER_SIZE];
    bytes[1] = tag;
    bytes[2..4].copy_from_slice(&flags.to_be_bytes());
    bytes[4..8].copy_from_slice(&stream_id.to_be_bytes());
    bytes[8..].copy_from_slice(&length.to_be_bytes());
    bytes
}

/// Speaks raw yamux frames to the connection under test and tracks what it answers.
struct Peer {
    to_node: Pipe,
    from_node: Pipe,
    unparsed: Vec<u8>,
    /// Bytes the peer may still send on [`STREAM_ID`] without breaking the node's window.
    credit: usize,
    /// Nonces of the pings the node sent and the peer has not answered.
    pings: VecDeque<u32>,
}

impl Peer {
    /// Opens [`STREAM_ID`] (a window update with the SYN flag and no extra credit).
    fn open_stream(&self) {
        self.to_node
            .push(&header(TAG_WINDOW_UPDATE, FLAG_SYN, STREAM_ID, 0));
    }

    /// Sends the peer's answer to a ping of the node.
    fn send_pong(&self, nonce: u32) {
        self.to_node.push(&header(TAG_PING, FLAG_ACK, 0, nonce));
    }

    /// Reads what the node wrote: window updates add credit, pings are queued.
    fn read_node_output(&mut self) {
        self.unparsed.extend(self.from_node.take_all());
        while self.unparsed.len() >= HEADER_SIZE {
            let tag = self.unparsed[1];
            let flags = u16::from_be_bytes([self.unparsed[2], self.unparsed[3]]);
            let stream_id = u32::from_be_bytes(self.unparsed[4..8].try_into().expect("4 bytes"));
            let field = u32::from_be_bytes(self.unparsed[8..12].try_into().expect("4 bytes"));
            let length = usize::try_from(field).expect("a u32 fits usize");
            let frame_size = if tag == TAG_DATA {
                HEADER_SIZE + length
            } else {
                HEADER_SIZE
            };
            if self.unparsed.len() < frame_size {
                break;
            }
            self.unparsed.drain(..frame_size);
            match tag {
                TAG_WINDOW_UPDATE if stream_id == STREAM_ID => self.credit += length,
                TAG_PING if flags & FLAG_SYN != 0 => self.pings.push_back(field),
                _ => {}
            }
        }
    }

    /// Sends one data frame, first waiting for the node to grant the credit it needs.
    async fn send_data(&mut self, body: &[u8]) {
        for _ in 0..WAIT_LIMIT.as_millis() {
            self.read_node_output();
            if self.credit >= body.len() {
                break;
            }
            time::sleep(Duration::from_millis(1)).await;
        }
        assert!(
            self.credit >= body.len(),
            "the node never granted the credit"
        );
        self.credit -= body.len();
        let length = u32::try_from(body.len()).expect("a frame body fits u32");
        let mut frame = header(TAG_DATA, 0, STREAM_ID, length).to_vec();
        frame.extend_from_slice(body);
        self.to_node.push(&frame);
    }

    /// Lets the connection under test read everything written so far.
    async fn settle(&self) {
        while self.to_node.unread_len() > 0 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
    }

    /// Waits for the first ping of the node and returns its nonce.
    async fn next_ping(&mut self) -> u32 {
        loop {
            self.read_node_output();
            if let Some(nonce) = self.pings.pop_front() {
                return nonce;
            }
            time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// The connection under test (server side), driven by a task, plus the scripted peer.
struct Harness {
    peer: Peer,
    inbound: mpsc::UnboundedReceiver<Stream>,
    driver: JoinHandle<()>,
}

impl Harness {
    fn start(config: Config) -> Self {
        let to_node = Pipe::default();
        let from_node = Pipe::default();
        let socket = Socket {
            incoming: to_node.clone(),
            outgoing: from_node.clone(),
        };
        let mut connection = Connection::new(socket, config, Mode::Server);
        let (sender, inbound) = mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            while let Some(Ok(stream)) = poll_fn(|cx| connection.poll_next_inbound(cx)).await {
                if sender.send(stream).is_err() {
                    return;
                }
            }
        });
        Self {
            peer: Peer {
                to_node,
                from_node,
                unparsed: Vec::new(),
                credit: STREAM_CREDIT,
                pings: VecDeque::new(),
            },
            inbound,
            driver,
        }
    }

    /// The peer opens [`STREAM_ID`]; returns the node's end of it.
    async fn open_stream(&mut self) -> Stream {
        self.peer.open_stream();
        within(self.inbound.recv())
            .await
            .expect("the connection accepts the stream")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Reads packets (one per held chunk) until `total` bytes arrived; returns their sizes.
async fn drain_packets(stream: &mut Stream, total: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut received = Vec::new();
    while received.len() < total {
        let packet = within(stream.next())
            .await
            .expect("the stream stays open")
            .expect("a readable packet");
        let bytes: &[u8] = packet.as_ref();
        sizes.push(bytes.len());
        received.extend_from_slice(bytes);
    }
    assert_eq!(received, pattern_bytes(0, total), "bytes arrive in order");
    sizes
}

#[tokio::test(flavor = "current_thread")]
async fn one_byte_frames_on_a_stalled_stream_hold_at_most_the_coalesced_bound() {
    let _lock = process_lock().await;
    let mut harness = Harness::start(Config::default());
    let mut stream = harness.open_stream().await;
    let before = resident_bytes();

    // The whole credit as 1-byte frames; nobody reads the stream.
    for start in (0..STREAM_CREDIT).step_by(256) {
        for index in start..start + 256 {
            harness.peer.send_data(&[pattern(index)]).await;
        }
        harness.peer.settle().await;
    }
    let held = resident_bytes().saturating_sub(before);
    eprintln!(
        "never-read stream: held {held} B, bound {HELD_BOUND_NEVER_READ} B, slack {MEASUREMENT_SLACK} B"
    );
    assert!(
        held <= HELD_BOUND_NEVER_READ + MEASUREMENT_SLACK,
        "1-byte frames hold {held} bytes, bound {HELD_BOUND_NEVER_READ} plus slack"
    );

    let sizes = drain_packets(&mut stream, STREAM_CREDIT).await;
    assert!(
        sizes.len() <= CHUNK_COUNT_BOUND,
        "{} chunks held, bound {CHUNK_COUNT_BOUND}",
        sizes.len()
    );
    assert!(sizes.iter().all(|size| *size <= COALESCE_LIMIT));
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_stream_refilled_with_small_frames_stays_under_the_bound() {
    const ROUNDS: usize = 1_000;
    const FRAME_SIZE: usize = 128;
    const FRAMES_PER_ROUND: usize = 64;
    let _lock = process_lock().await;
    let mut harness = Harness::start(Config::default());
    let mut stream = harness.open_stream().await;
    let before = resident_bytes();

    // Every round the reader takes all but one byte, so the front chunk is never emptied
    // and keeps its consumed prefix: the case a merge test on the unread length gets wrong.
    let (mut sent, mut read) = (0_usize, 0_usize);
    for _ in 0..ROUNDS {
        for _ in 0..FRAMES_PER_ROUND {
            harness
                .peer
                .send_data(&pattern_bytes(sent, FRAME_SIZE))
                .await;
            sent += FRAME_SIZE;
        }
        harness.peer.settle().await;
        let mut taken = vec![0_u8; sent - read - 1];
        within(stream.read_exact(&mut taken)).await.expect("read");
        assert_eq!(
            taken,
            pattern_bytes(read, taken.len()),
            "bytes arrive in order"
        );
        read += taken.len();
    }
    let held = resident_bytes().saturating_sub(before);
    eprintln!("refilled stream: held {held} B, bound {HELD_BOUND} B, slack {MEASUREMENT_SLACK} B");
    assert!(
        held <= HELD_BOUND + MEASUREMENT_SLACK,
        "a refilled stream holds {held} bytes, bound {HELD_BOUND} plus slack"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn honest_16_kib_frames_are_not_merged() {
    const FRAMES: usize = STREAM_CREDIT / COALESCE_LIMIT;
    let _lock = process_lock().await;
    let mut harness = Harness::start(Config::default());
    let mut stream = harness.open_stream().await;

    for frame in 0..FRAMES {
        harness
            .peer
            .send_data(&pattern_bytes(frame * COALESCE_LIMIT, COALESCE_LIMIT))
            .await;
    }
    harness.peer.settle().await;

    let sizes = drain_packets(&mut stream, STREAM_CREDIT).await;
    assert_eq!(
        sizes,
        vec![COALESCE_LIMIT; FRAMES],
        "one chunk per honest frame"
    );
}

/// The credit a peer holds on [`STREAM_ID`] after the node answered a fast reader, for a
/// connection whose round-trip time measures as long (so growth would trigger).
async fn outstanding_credit_after_a_fast_read(config: Config) -> usize {
    const PONG_DELAY: Duration = Duration::from_millis(500);
    const SENT: usize = 3 * STREAM_CREDIT / 4;
    let mut harness = Harness::start(config);

    // The late pong gives the connection a round-trip time of at least `PONG_DELAY`, so a
    // stream that fills half its window within two round-trips may double its window.
    let nonce = within(harness.peer.next_ping()).await;
    time::sleep(PONG_DELAY).await;
    harness.peer.send_pong(nonce);

    let mut stream = harness.open_stream().await;
    for frame in 0..SENT / COALESCE_LIMIT {
        harness
            .peer
            .send_data(&pattern_bytes(frame * COALESCE_LIMIT, COALESCE_LIMIT))
            .await;
    }
    harness.peer.settle().await;
    let mut taken = vec![0_u8; SENT];
    within(stream.read_exact(&mut taken)).await.expect("read");

    // A further read polls the window update the node owes after the buffer emptied.
    let mut one = [0_u8; 1];
    assert!(
        time::timeout(Duration::from_millis(50), stream.read(&mut one))
            .await
            .is_err(),
        "no more data was sent"
    );
    let before_update = harness.peer.credit;
    for _ in 0..50 {
        time::sleep(Duration::from_millis(10)).await;
        harness.peer.read_node_output();
    }
    assert!(
        harness.peer.credit > before_update,
        "the node granted no window update, so the test would pass without a cap"
    );
    harness.peer.credit
}

#[tokio::test(flavor = "current_thread")]
async fn the_connection_window_never_passes_the_stream_limit_times_the_credit() {
    let _lock = process_lock().await;
    let mut limited = Config::default();
    limited.set_max_num_streams(4);
    for (name, config) in [("default", Config::default()), ("four streams", limited)] {
        let outstanding = outstanding_credit_after_a_fast_read(config).await;
        assert!(
            outstanding <= STREAM_CREDIT,
            "{name}: the stream window grew to {outstanding} bytes, the credit is {STREAM_CREDIT}"
        );
    }
}
