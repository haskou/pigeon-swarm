// SPDX-License-Identifier: AGPL-3.0-only
//! The `yamux_frames` family (`docs/security/fuzzing.md`, "Decoder targets", family F12): the
//! harness drives the `yamux` configuration of a node connection for every cap, each of its oracles
//! C7 to C9 stops the run on a breach and passes what it must, and the facts of the vendored `yamux`
//! that the bounds of ADR 0021 section 2.14 count hold under the driver. The harness also drives
//! the configuration of a client connection (`Mode::Client` at `Vc` streams), where the streams the
//! node opens and the requests of the client share one limit.
#![expect(
    clippy::expect_used,
    reason = "the helpers of a test stop it at the first broken expectation, like its asserts"
)]

use pigeon_fuzz::decoders::yamux_frames::{
    CHUNK_COUNT_BOUND, Outcome, STREAM_CREDIT, check_held_stream, check_new_streams,
    check_stream_limit, data, drive, drive_client, frame, input, segment_length,
};
use pigeon_net::transport::{CLIENT_STREAM_LIMIT, TransportWindows};
use yamux::Mode;

/// Segments as long as the length byte names.
const WHOLE: usize = usize::MAX;
const SYN: u16 = 1;
/// The largest body the vendored `yamux` reads (`MAX_FRAME_BODY_LEN` of `src/frame/io.rs`, 1 MiB),
/// the frame-body term of ADR 0021 section 2.14.
const FRAME_BODY_AT_MOST: u32 = 1024 * 1024;

fn outcome(bytes: &[u8]) -> Outcome {
    drive(bytes).expect("a non-empty input")
}

fn streams_opened(count: u32) -> Vec<u8> {
    (0..count)
        .flat_map(|index| data(SYN, 2 * index + 1, b"s"))
        .collect()
}

/// `yamux::Config` has no accessor, so the harness and the product cannot be compared field by
/// field. Both build it from the same two inputs, the library default and the stream limit of
/// `TransportWindows`, and the credit is the one `STREAM_CREDIT_BYTES` that `pigeon-net` pins
/// against the window it builds. These two tests compare the stream limit by value.
#[test]
fn the_harness_drives_the_stream_limit_of_a_node_connection_for_every_cap() {
    for cap in 0..=255_u8 {
        assert_eq!(
            outcome(&[cap]).stream_limit,
            TransportWindows::node(usize::from(cap)).streams(),
            "cap {cap}"
        );
    }
}

/// `count` streams the node opens to a client, SYN frames of the even ids 2, 4, ... (the client
/// opens the odd ones).
fn node_streams(count: u32) -> Vec<u8> {
    (1..=count)
        .flat_map(|index| data(SYN, 2 * index, b"s"))
        .collect()
}

#[test]
fn the_harness_drives_the_stream_limit_of_a_client_connection() {
    // Every client test below passes `CLIENT_STREAM_LIMIT` to `drive_client`.
    assert_eq!(TransportWindows::CLIENT.streams(), CLIENT_STREAM_LIMIT);
}

#[test]
fn byte_zero_is_the_stream_cap_of_the_node() {
    // `V = 2 x cap + 4 + 1`: the two request protocols at the cap, the four
    // streams of `identify` and the one notify stream (`NOTIFY_STREAMS`).
    for (cap, limit) in [(0, 5), (4, 13), (99, 203), (255, 515)] {
        assert_eq!(outcome(&[cap]).stream_limit, limit, "cap {cap}");
    }
}

#[test]
fn a_segment_is_one_to_128_bytes_or_4_kib_steps_up_to_512_kib() {
    assert_eq!(segment_length(0), 1);
    assert_eq!(segment_length(127), 128);
    assert_eq!(segment_length(128), 4096);
    assert_eq!(segment_length(255), 512 * 1024);
}

#[test]
fn the_connection_accepts_the_stream_limit_and_refuses_one_stream_more() {
    // 13 at the default cap of 4: the limit counts the notify stream
    // (`NOTIFY_STREAMS`) besides the request and `identify` streams.
    let at_limit = outcome(&input(4, Mode::Server, 0, &streams_opened(13), WHOLE));
    assert_eq!(at_limit.accepted_streams, 13);
    let over = outcome(&input(4, Mode::Server, 0, &streams_opened(14), WHOLE));
    assert_eq!(over.accepted_streams, 13);
    // Stream 14 is refused with a go-away and the connection reads on: the bound
    // is the refusal, and a peer that ignores the go-away keeps its 13 streams.
    assert!(!over.ended_before_eof);
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_connection_accepts_three_node_streams_and_refuses_a_fourth() {
    // The node opens none to a client, but `yamux` counts both directions in one table, so a
    // peer that opens streams anyway holds at most the three of the limit.
    let at_limit = drive_client(CLIENT_STREAM_LIMIT, &node_streams(3), 0, &[]);
    assert_eq!(at_limit.accepted_streams, 3);
    assert!(!at_limit.ended_before_eof);
    // Stream four is refused at its header, before a stream exists, with a go-away that the
    // connection writes (as on the node side: an honest peer closes, one that ignores it keeps
    // its three streams).
    let over = drive_client(CLIENT_STREAM_LIMIT, &node_streams(4), 0, &[]);
    assert_eq!(over.accepted_streams, 3);
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_opens_two_requests_and_the_notify_stream_and_a_node_stream_is_refused() {
    // Two requests and the notify stream are the three streams of the limit, and the
    // connection lives: a request succeeds at the limit.
    let at_limit = drive_client(CLIENT_STREAM_LIMIT, &[], 3, &[]);
    assert_eq!(
        (at_limit.accepted_streams, at_limit.outbound_streams),
        (0, 3)
    );
    assert!(!at_limit.ended_before_eof);
    // A node stream is the fourth stream of the table: refused at its header.
    let after = data(SYN, 2, b"s");
    let over = drive_client(CLIENT_STREAM_LIMIT, &[], 3, &after);
    assert_eq!((over.accepted_streams, over.outbound_streams), (0, 3));
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_opens_no_more_streams_than_the_limit() {
    let three = drive_client(CLIENT_STREAM_LIMIT, &[], 3, &[]);
    assert_eq!(three.outbound_streams, 3);
    let four = drive_client(CLIENT_STREAM_LIMIT, &[], 4, &[]);
    assert_eq!(four.outbound_streams, 3);
}

#[test]
fn a_node_that_holds_the_whole_limit_leaves_the_client_no_request() {
    // Availability against a node the client chose, which can refuse the request anyway.
    let held = drive_client(CLIENT_STREAM_LIMIT, &node_streams(3), 1, &[]);
    assert_eq!((held.accepted_streams, held.outbound_streams), (3, 0));
}

#[test]
fn a_frame_body_over_one_mebibyte_ends_the_connection_at_its_header() {
    let over = frame(0, SYN, 1, FRAME_BODY_AT_MOST + 1, &[]);
    assert!(outcome(&input(4, Mode::Server, 0, &over, WHOLE)).ended_before_eof);
    // A header of exactly 1 MiB is read on: the connection waits for its body.
    let largest = frame(0, SYN, 1, FRAME_BODY_AT_MOST, &[]);
    assert!(!outcome(&input(4, Mode::Server, 0, &largest, WHOLE)).ended_before_eof);
}

#[test]
fn a_first_body_over_the_stream_credit_opens_no_stream() {
    let over = data(SYN, 1, &vec![0; STREAM_CREDIT + 1]);
    assert_eq!(
        outcome(&input(4, Mode::Server, 0, &over, WHOLE)).accepted_streams,
        0
    );
    let at_credit = data(SYN, 1, &vec![0; STREAM_CREDIT]);
    let held = outcome(&input(4, Mode::Server, 0, &at_credit, WHOLE));
    assert_eq!(held.accepted_streams, 1);
    assert_eq!(held.largest_hold.0, STREAM_CREDIT);
}

#[test]
fn small_frames_on_a_stream_nobody_reads_merge_into_one_chunk() {
    // Rule Y-C: 40 bodies of one byte after a 4-byte first body stay one chunk.
    let mut wire = data(SYN, 1, b"open");
    for _ in 0..40 {
        wire.extend(data(0, 1, b"x"));
    }
    let held = outcome(&input(4, Mode::Server, 0, &wire, WHOLE));
    assert_eq!(held.largest_hold, (44, 1));
}

#[test]
fn one_byte_segments_open_the_same_streams_as_whole_ones() {
    let wire = [data(SYN, 1, b"open"), data(SYN, 3, b"more")].concat();
    let whole = outcome(&input(4, Mode::Server, 0, &wire, WHOLE));
    let bytewise = outcome(&input(4, Mode::Server, 0, &wire, 1));
    assert_eq!(whole.accepted_streams, 2);
    assert_eq!(bytewise.accepted_streams, whole.accepted_streams);
    assert_eq!(bytewise.largest_hold, whole.largest_hold);
}

#[test]
fn each_side_accepts_only_the_stream_ids_of_its_peer() {
    // The dialer opens odd stream ids, the listener even ones.
    let odd = data(SYN, 1, b"odd");
    let even = data(SYN, 2, b"even");
    assert_eq!(
        outcome(&input(4, Mode::Server, 0, &odd, WHOLE)).accepted_streams,
        1
    );
    assert_eq!(
        outcome(&input(4, Mode::Server, 0, &even, WHOLE)).accepted_streams,
        0
    );
    assert_eq!(
        outcome(&input(4, Mode::Client, 0, &even, WHOLE)).accepted_streams,
        1
    );
    assert_eq!(
        outcome(&input(4, Mode::Client, 0, &odd, WHOLE)).accepted_streams,
        0
    );
}

#[test]
fn a_ping_is_answered_with_one_header_more_than_no_frame() {
    let silent = outcome(&input(4, Mode::Server, 0, &[], WHOLE));
    let pinged = outcome(&input(4, Mode::Server, 0, &frame(2, SYN, 0, 7, &[]), WHOLE));
    assert_eq!(pinged.written_bytes, silent.written_bytes + 12);
}

#[test]
#[should_panic(expected = "HIGH oracle C7 breached")]
fn the_stream_limit_oracle_raises_on_one_stream_over_the_limit() {
    check_stream_limit(13, 12);
}

#[test]
fn the_stream_limit_oracle_passes_the_limit() {
    check_stream_limit(12, 12);
}

#[test]
#[should_panic(expected = "HIGH oracle C8 breached")]
fn the_held_stream_oracle_raises_on_one_byte_over_the_credit() {
    check_held_stream(STREAM_CREDIT + 1, 1);
}

#[test]
#[should_panic(expected = "HIGH oracle C8 breached")]
fn the_held_stream_oracle_raises_on_one_chunk_over_the_bound() {
    check_held_stream(1, CHUNK_COUNT_BOUND + 1);
}

#[test]
fn the_held_stream_oracle_passes_the_credit_in_34_chunks() {
    assert_eq!(CHUNK_COUNT_BOUND, 34);
    check_held_stream(STREAM_CREDIT, CHUNK_COUNT_BOUND);
}

#[test]
#[should_panic(expected = "HIGH oracle C9 breached")]
fn the_new_stream_oracle_raises_on_more_streams_than_headers_and_one() {
    check_new_streams(3, 23);
}

#[test]
fn the_new_stream_oracle_passes_one_stream_per_header_and_one() {
    check_new_streams(2, 23);
    check_new_streams(3, 24);
}
