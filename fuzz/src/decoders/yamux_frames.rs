// SPDX-License-Identifier: AGPL-3.0-only
//! Family F12, the frame decoder of the vendored `yamux` (`vendor/yamux`, `PIGEON-PATCH.md`): one
//! `yamux::Connection` with the configuration of a node connection reads the input as the bytes a
//! peer sends (frame headers, data, window updates, pings, go-aways), cut into segments by the input.
//!
//! Byte 0 picks the one decoder and is the stream cap (0 to 255, a strict superset of the validated
//! 1 to 99), so the stream limit is `V = transport_stream_limit(cap)`; bit 0 of byte 1 picks the side
//! (clear: the node accepted the connection, set: it dialed). The rest is segments, each a length
//! byte ([`segment_length`]), a read mask and its bytes. The driver needs no runtime, timer or
//! answer: per segment it drains `poll_next_inbound`, then gives one read of at most
//! [`READ_BYTES`] to each held stream `i` whose mask bit `i % 8` is set. It holds every accepted
//! stream, drains each one chunk by chunk after the last segment, then ends the input and drains
//! the connection once more.
//!
//! Oracles C7 to C9 (`docs/security/fuzzing.md`, "Decoder targets"), values of `PIGEON-PATCH.md`:
//! at most `V` streams, the premises of the bound `H` per stream, one new stream per frame header.

use std::cell::Cell;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use libp2p::futures::{AsyncRead, AsyncWrite, Stream as _};
use pigeon_net::transport::{STREAM_CREDIT_BYTES, transport_stream_limit};
use yamux::{Config, Connection, Mode, Stream};

use super::{Verdict, breach, pick};

/// The decoders, in selector order.
pub const DECODERS: [&str; 1] = ["yamux::Connection (frame header and body, streams, windows)"];

/// `W`: the credit of a stream, which rule Y-W keeps as the most its window reaches.
pub const STREAM_CREDIT: usize = STREAM_CREDIT_BYTES as usize;
/// `C`: a body joins the tail chunk while the chunk stays within this size (rule Y-C); it is
/// `DEFAULT_SPLIT_SEND_SIZE` of `yamux`, which is private.
pub const COALESCE_LIMIT: usize = 16 * 1024;
/// `2W / C + 2`: the most chunks a stream holds (`PIGEON-PATCH.md`, "Bound on the bytes a stream
/// holds").
pub const CHUNK_COUNT_BOUND: usize = 2 * STREAM_CREDIT / COALESCE_LIMIT + 2;
/// The size of a `yamux` frame header (`HEADER_SIZE`, private): every new stream needs one.
pub const HEADER_BYTES: usize = 12;
/// The most bytes one read of a held stream takes: less than a chunk, so a read can leave the
/// consumed prefix that rule Y-C counts.
pub const READ_BYTES: usize = 4096;

/// The frame tags and flags of the `yamux` specification.
const TAG_DATA: u8 = 0;
const TAG_WINDOW_UPDATE: u8 = 1;
const TAG_PING: u8 = 2;
const TAG_GO_AWAY: u8 = 3;
const FLAG_SYN: u16 = 1;
const FLAG_ACK: u16 = 2;
const FLAG_FIN: u16 = 4;
const FLAG_RST: u16 = 8;
/// The side bit of byte 1: set when the node dialed the connection.
const SIDE_DIALED: u8 = 1;

/// The `yamux` configuration the harness drives: the library default with `stream_limit` streams,
/// the steps of `pigeon_net::transport::yamux_config`. `yamux::Config` has no accessor, so
/// `fuzz/tests/yamux_frames.rs` compares what feeds it, the stream limit of `TransportWindows`, by
/// value for every cap, and the credit is `STREAM_CREDIT_BYTES`.
#[must_use]
fn harness_config(stream_limit: usize) -> Config {
    let mut config = Config::default();
    config.set_max_num_streams(stream_limit);
    config
}

/// The bytes of a segment whose length byte is `code`: `code + 1` when `code` is below 128, else
/// `(code - 127)` times 4 KiB, so 1-byte segments and bodies past the credit are both reachable.
#[must_use]
pub fn segment_length(code: u8) -> usize {
    match code.checked_sub(128) {
        None => usize::from(code) + 1,
        Some(long) => (usize::from(long) + 1) * 4096,
    }
}

/// What one input did to the connection, for the tests of the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// `V`, the stream limit byte 0 named.
    pub stream_limit: usize,
    /// The inbound streams the connection accepted (all of them held to the end).
    pub accepted_streams: usize,
    /// The outbound streams the connection opened (`0` for [`drive`], whose driver opens none).
    pub outbound_streams: usize,
    /// Whether the connection ended (an error or its end) before the input did.
    pub ended_before_eof: bool,
    /// The bytes the connection wrote: its pings, pongs, window updates and go-aways.
    pub written_bytes: usize,
    /// The most unread bytes and the most chunks one held stream had after the last segment.
    pub largest_hold: (usize, usize),
}

/// One segment: the end of its bytes in the wire bytes, and its read mask.
struct Segment {
    end: usize,
    read_mask: u8,
}

/// An input read as a cap, a side and segments.
struct Script {
    stream_limit: usize,
    mode: Mode,
    wire: Vec<u8>,
    segments: Vec<Segment>,
}

fn script(bytes: &[u8]) -> Option<Script> {
    let (&cap, rest) = bytes.split_first()?;
    let (side, mut rest) = rest
        .split_first()
        .map_or((0, &[][..]), |(&side, rest)| (side, rest));
    let mode = if side & SIDE_DIALED == 0 {
        Mode::Server
    } else {
        Mode::Client
    };
    let mut wire = Vec::new();
    let mut segments = Vec::new();
    while let [code, read_mask, after @ ..] = rest {
        let take = segment_length(*code).min(after.len());
        wire.extend_from_slice(&after[..take]);
        segments.push(Segment {
            end: wire.len(),
            read_mask: *read_mask,
        });
        rest = &after[take..];
    }
    Some(Script {
        stream_limit: transport_stream_limit(usize::from(cap)),
        mode,
        wire,
        segments,
    })
}

/// What the driver shares with the socket of the connection under test.
#[derive(Default)]
struct Feed {
    /// The wire bytes the socket may hand out so far: the end of the current segment.
    released: Cell<usize>,
    /// Whether the input has ended: the socket reads EOF after the last released byte.
    ended: Cell<bool>,
    /// The bytes the connection wrote.
    written: Cell<usize>,
}

/// The socket of the connection: reads the released wire bytes, then `Pending` until the next
/// segment or EOF once the input ended; accepts and drops every write.
struct Socket {
    wire: Vec<u8>,
    read: usize,
    feed: Rc<Feed>,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let available = this.feed.released.get().saturating_sub(this.read);
        if available == 0 && !this.feed.ended.get() {
            return Poll::Pending;
        }
        let count = available.min(buf.len());
        buf[..count].copy_from_slice(&this.wire[this.read..this.read + count]);
        this.read += count;
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.feed.written.set(self.feed.written.get() + buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Oracle C7: the connection accepted at most `stream_limit` inbound streams. The driver holds
/// every stream, so `yamux` removes none and `accepted` is the count it holds at once.
///
/// # Panics
///
/// With a HIGH breach when `accepted` is over `stream_limit`.
pub fn check_stream_limit(accepted: usize, stream_limit: usize) {
    if accepted > stream_limit {
        breach(
            "C7",
            DECODERS[0],
            &format!("{accepted} inbound streams accepted, over the limit of {stream_limit}"),
        );
    }
}

/// Oracle C8: after the last segment a held stream holds at most `W` unread bytes in at most
/// `2W / C + 2` chunks, the premises of the bound `H` of `PIGEON-PATCH.md`.
///
/// # Panics
///
/// With a HIGH breach when `unread` is over `W` or `chunks` over the chunk bound.
pub fn check_held_stream(unread: usize, chunks: usize) {
    if unread > STREAM_CREDIT || chunks > CHUNK_COUNT_BOUND {
        breach(
            "C8",
            DECODERS[0],
            &format!(
                "a stream holds {unread} unread bytes in {chunks} chunks, over \
                 {STREAM_CREDIT} bytes or {CHUNK_COUNT_BOUND} chunks"
            ),
        );
    }
}

/// Oracle C9: no more new streams than frame headers in `wire_bytes`, plus one; a connection that
/// hands out streams no frame opened would never stop.
///
/// # Panics
///
/// With a HIGH breach when `accepted` is over `wire_bytes / 12 + 1`.
pub fn check_new_streams(accepted: usize, wire_bytes: usize) {
    let bound = wire_bytes / HEADER_BYTES + 1;
    if accepted > bound {
        breach(
            "C9",
            DECODERS[0],
            &format!("{accepted} new streams from {wire_bytes} bytes, over {bound}"),
        );
    }
}

/// The connection under test and the streams it handed out.
struct Driver {
    connection: Connection<Socket>,
    held: Vec<Stream>,
    /// The outbound streams the client opened, held like the inbound ones.
    outbound: Vec<Stream>,
    stream_limit: usize,
    wire_bytes: usize,
}

impl Driver {
    /// Polls `poll_next_inbound` until it is pending or the connection has ended; true when it
    /// has ended. Every stream counts against C7 and C9, which also end the loop.
    fn drain_inbound(&mut self, context: &mut Context<'_>) -> bool {
        loop {
            match self.connection.poll_next_inbound(context) {
                Poll::Ready(Some(Ok(stream))) => {
                    self.held.push(stream);
                    // `yamux` counts both directions in one table, so the held streams of the
                    // client count too (none in a fuzz input).
                    check_stream_limit(self.held.len() + self.outbound.len(), self.stream_limit);
                    check_new_streams(self.held.len(), self.wire_bytes);
                }
                Poll::Ready(Some(Err(_)) | None) => return true,
                Poll::Pending => return false,
            }
        }
    }

    /// Opens up to `count` outbound streams and holds them; stops at the first refusal, which ends
    /// the connection (`yamux` turns `TooManyStreams` into its clean-up).
    fn open_outbound(&mut self, count: usize, context: &mut Context<'_>) {
        for _ in 0..count {
            let Poll::Ready(Ok(stream)) = self.connection.poll_new_outbound(context) else {
                return;
            };
            self.outbound.push(stream);
        }
    }

    /// One read of at most [`READ_BYTES`] of each held stream `i` whose bit `i % 8` is set.
    fn read_marked(&mut self, read_mask: u8, context: &mut Context<'_>) {
        let mut buf = [0; READ_BYTES];
        for (index, stream) in self.held.iter_mut().enumerate() {
            if read_mask & (1 << (index % 8)) != 0 {
                let _read = Pin::new(stream).poll_read(context, &mut buf);
            }
        }
    }

    /// Takes every chunk each held stream holds, one `Packet` per chunk, without polling the
    /// connection, and holds each stream to C8; returns the most unread bytes and chunks.
    fn drain_chunks(&mut self, context: &mut Context<'_>) -> (usize, usize) {
        let mut largest = (0, 0);
        for stream in &mut self.held {
            let (mut unread, mut chunks) = (0, 0);
            while let Poll::Ready(Some(Ok(packet))) = Pin::new(&mut *stream).poll_next(context) {
                unread += packet.as_ref().len();
                chunks += 1;
                check_held_stream(unread, chunks);
            }
            largest = (largest.0.max(unread), largest.1.max(chunks));
        }
        largest
    }
}

/// Drives one connection through the input; `None` for an empty input.
#[must_use]
pub fn drive(bytes: &[u8]) -> Option<Outcome> {
    Some(drive_script(script(bytes)?, 0))
}

/// Drives a client connection (`Mode::Client`: the node opens even stream ids, the client odd
/// ones) of `stream_limit` streams: the `before` bytes arrive, the client opens `requests`
/// outbound streams, the `after` bytes arrive. This is the harness of the client connection of
/// ADR 0021 section 2.14, "The client connection", where the limit is `Vc` and the node's streams
/// share it with the client's requests; the fuzz input format has no such side and is unchanged.
#[must_use]
pub fn drive_client(stream_limit: usize, before: &[u8], requests: usize, after: &[u8]) -> Outcome {
    let wire = [before, after].concat();
    let segments = vec![
        Segment {
            end: before.len(),
            read_mask: 0,
        },
        Segment {
            end: wire.len(),
            read_mask: 0,
        },
    ];
    drive_script(
        Script {
            stream_limit,
            mode: Mode::Client,
            wire,
            segments,
        },
        requests,
    )
}

/// Drives the connection through the script; the client opens `requests` outbound streams after
/// the first segment.
fn drive_script(script: Script, requests: usize) -> Outcome {
    let Script {
        stream_limit,
        mode,
        wire,
        segments,
    } = script;
    let feed = Rc::new(Feed::default());
    let wire_bytes = wire.len();
    let socket = Socket {
        wire,
        read: 0,
        feed: Rc::clone(&feed),
    };
    let mut driver = Driver {
        connection: Connection::new(socket, harness_config(stream_limit), mode),
        held: Vec::new(),
        outbound: Vec::new(),
        stream_limit,
        wire_bytes,
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut ended_before_eof = false;
    for (index, segment) in segments.iter().enumerate() {
        feed.released.set(segment.end);
        ended_before_eof |= driver.drain_inbound(&mut context);
        driver.read_marked(segment.read_mask, &mut context);
        if index == 0 {
            driver.open_outbound(requests, &mut context);
        }
    }
    let largest_hold = driver.drain_chunks(&mut context);
    feed.ended.set(true);
    driver.drain_inbound(&mut context);
    Outcome {
        stream_limit,
        accepted_streams: driver.held.len(),
        outbound_streams: driver.outbound.len(),
        ended_before_eof,
        written_bytes: feed.written.get(),
        largest_hold,
    }
}

/// Drives the input with every oracle armed; the input is accepted when the connection accepted
/// a stream. `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (_, decoder) = pick(*bytes.first()?, &DECODERS);
    let outcome = drive(bytes)?;
    Some(Verdict {
        decoder,
        accepted: outcome.accepted_streams > 0,
    })
}

/// A frame: the 12-byte header (version 0, tag, flags, stream id, length) and `body`.
#[must_use]
pub fn frame(tag: u8, flags: u16, stream_id: u32, length: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, tag];
    bytes.extend_from_slice(&flags.to_be_bytes());
    bytes.extend_from_slice(&stream_id.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

/// A data frame of `body` on `stream_id`.
#[must_use]
pub fn data(flags: u16, stream_id: u32, body: &[u8]) -> Vec<u8> {
    let Ok(length) = u32::try_from(body.len()) else {
        crate::breach::harness_fault("a seed body over 4 GiB");
    };
    frame(TAG_DATA, flags, stream_id, length, body)
}

/// The length byte of a segment of `bytes` bytes: 1 to 128, or a multiple of 4 KiB up to 512 KiB.
fn length_code(bytes: usize) -> u8 {
    let code = if bytes <= 128 {
        bytes - 1
    } else {
        bytes / 4096 + 127
    };
    let Ok(code) = u8::try_from(code) else {
        crate::breach::harness_fault("a segment no length byte names");
    };
    code
}

/// An input of stream cap `cap`, side `mode`, and `wire` in the longest segments the length byte
/// names, each with `read_mask`; `piece` caps the segment length (1 for 1-byte segments).
#[must_use]
pub fn input(cap: u8, mode: Mode, read_mask: u8, wire: &[u8], piece: usize) -> Vec<u8> {
    let side = match mode {
        Mode::Server => 0,
        Mode::Client => SIDE_DIALED,
    };
    let mut bytes = vec![cap, side];
    let mut rest = wire;
    while !rest.is_empty() {
        let longest = if rest.len() >= 4096 && piece >= 4096 {
            (rest.len().min(piece) / 4096).min(128) * 4096
        } else {
            rest.len().min(piece).min(128)
        };
        bytes.extend_from_slice(&[length_code(longest), read_mask]);
        bytes.extend_from_slice(&rest[..longest]);
        rest = &rest[longest..];
    }
    bytes
}

/// Segments as long as the length byte names: [`input`] cuts nothing short.
const WHOLE: usize = usize::MAX;

/// The seeds: each kind of frame and each refusal of the decoder, at the caps 1, 4 and 99, on both
/// sides, in long and in 1-byte segments.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let opened = data(FLAG_SYN, 1, b"open");
    let on_open = [opened.clone(), data(0, 1, &[0x5a; 64])].concat();
    let update = frame(TAG_WINDOW_UPDATE, 0, 1, 4096, &[]);
    let mut seeds = vec![
        input(4, Mode::Server, 0, &opened, 1),
        input(1, Mode::Server, 0xFF, &on_open, WHOLE),
        input(
            99,
            Mode::Server,
            0,
            &frame(TAG_WINDOW_UPDATE, FLAG_SYN, 3, 0, &[]),
            WHOLE,
        ),
        input(4, Mode::Server, 0x01, &[on_open, update].concat(), WHOLE),
        input(4, Mode::Client, 0, &data(FLAG_SYN, 2, b"even"), WHOLE),
        input(4, Mode::Client, 0, &data(FLAG_SYN, 1, b"odd"), WHOLE),
    ];
    seeds.extend(
        server_seeds(&opened)
            .iter()
            .map(|wire| input(4, Mode::Server, 0, wire, WHOLE)),
    );
    let mut never_read = data(FLAG_SYN, 3, b"read");
    never_read.extend(&opened);
    for _ in 0..40 {
        never_read.extend(data(0, 1, b"x"));
    }
    seeds.push(input(4, Mode::Server, 0x01, &never_read, WHOLE));
    seeds
}

/// The wire bytes of the seeds of a connection the node accepted at the default cap: `opened`
/// (stream 1 with a short first body) and what follows it, the frames of the other kinds and the
/// refusals (a version other than 0, an unknown tag, a body past 1 MiB or past the credit, a stream
/// id of the wrong side, stream `V + 1`).
fn server_seeds(opened: &[u8]) -> Vec<Vec<u8>> {
    let after_open = |next: Vec<u8>| [opened, &next].concat();
    vec![
        opened.to_vec(),
        after_open(data(FLAG_FIN, 1, b"end")),
        after_open(data(FLAG_RST, 1, &[])),
        frame(TAG_PING, FLAG_SYN, 0, 7, &[]),
        frame(TAG_PING, FLAG_ACK, 0, 0, &[]),
        after_open(frame(TAG_GO_AWAY, 0, 0, 0, &[])),
        [&[1], &opened[1..]].concat(),
        frame(4, 0, 1, 0, &[]),
        frame(TAG_DATA, FLAG_SYN, 1, 1024 * 1024 + 1, &[]),
        data(FLAG_SYN, 1, &vec![0x33; STREAM_CREDIT + 1]),
        after_open(data(0, 1, &vec![0x33; STREAM_CREDIT])),
        data(FLAG_SYN, 2, b"even"),
        (0..13)
            .flat_map(|index| data(FLAG_SYN, 2 * index + 1, b"s"))
            .collect(),
    ]
}
