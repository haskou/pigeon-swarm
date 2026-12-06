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
    check_stream_limit, data, drive, drive_client, frame, harness_config, input, segment_length,
};
use pigeon_net::transport::{
    CLIENT_STREAM_LIMIT, TransportWindows, transport_stream_limit, yamux_config,
};
use yamux::Mode;

/// Segments as long as the length byte names.
const WHOLE: usize = usize::MAX;
const SYN: u16 = 1;
/// The largest body the vendored `yamux` reads (`MAX_FRAME_BODY_LEN` of `src/frame/io.rs`, 1 MiB),
/// the frame-body term of ADR 0021 section 2.14.
const FRAME_BODY_AT_MOST: u32 = 1024 * 1024;

/// Whether the node's configuration for `node_limit` streams prints as the harness configuration
/// for `harness_limit` (both types derive `Debug`, every field printed).
fn node_and_harness_agree(node_limit: usize, harness_limit: usize) -> bool {
    format!("{:?}", yamux_config(node_limit))
        == format!("Config({:?})", harness_config(harness_limit))
}

fn outcome(bytes: &[u8]) -> Outcome {
    drive(bytes).expect("a non-empty input")
}

fn streams_opened(count: u32) -> Vec<u8> {
    (0..count)
        .flat_map(|index| data(SYN, 2 * index + 1, b"s"))
        .collect()
}

#[test]
fn the_harness_drives_the_yamux_configuration_of_a_node_connection_for_every_cap() {
    for cap in 0..=255 {
        let limit = transport_stream_limit(cap);
        assert!(node_and_harness_agree(limit, limit), "cap {cap}");
    }
}

/// Whether the client's configuration prints as the harness configuration for `harness_limit`.
fn client_and_harness_agree(harness_limit: usize) -> bool {
    format!("{:?}", TransportWindows::CLIENT.yamux())
        == format!("Config({:?})", harness_config(harness_limit))
}

/// `count` streams the node opens to a client, SYN frames of the even ids 2, 4, ... (the client
/// opens the odd ones).
fn node_streams(count: u32) -> Vec<u8> {
    (1..=count)
        .flat_map(|index| data(SYN, 2 * index, b"s"))
        .collect()
}

#[test]
fn the_harness_drives_the_yamux_configuration_of_a_client_connection() {
    assert!(client_and_harness_agree(CLIENT_STREAM_LIMIT));
    // The compare tells one stream more apart: it would not pass a harness at another limit.
    assert!(!client_and_harness_agree(CLIENT_STREAM_LIMIT + 1));
}

#[test]
fn the_configuration_compare_tells_one_stream_more_apart() {
    let limit = transport_stream_limit(4);
    assert!(!node_and_harness_agree(limit, limit + 1));
}

#[test]
fn byte_zero_is_the_stream_cap_of_the_node() {
    for (cap, limit) in [(0, 4), (4, 12), (99, 202), (255, 514)] {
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
    let at_limit = outcome(&input(4, Mode::Server, 0, &streams_opened(12), WHOLE));
    assert_eq!(at_limit.accepted_streams, 12);
    let over = outcome(&input(4, Mode::Server, 0, &streams_opened(13), WHOLE));
    assert_eq!(over.accepted_streams, 12);
    // Stream 13 is refused with a go-away and the connection reads on: the bound
    // is the refusal, and a peer that ignores the go-away keeps its 12 streams.
    assert!(!over.ended_before_eof);
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_connection_accepts_four_node_streams_and_refuses_a_fifth() {
    let at_limit = drive_client(CLIENT_STREAM_LIMIT, &node_streams(4), 0, &[]);
    assert_eq!(at_limit.accepted_streams, 4);
    assert!(!at_limit.ended_before_eof);
    // Stream five is refused at its header, before a stream exists, with a go-away that the
    // connection writes (as on the node side: an honest peer closes, one that ignores it keeps
    // its four streams).
    let over = drive_client(CLIENT_STREAM_LIMIT, &node_streams(5), 0, &[]);
    assert_eq!(over.accepted_streams, 4);
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_opens_two_requests_beside_two_node_streams_and_the_next_node_stream_is_refused() {
    // Two node streams and two requests are the four streams of the limit, and the connection
    // lives: a request succeeds at the limit.
    let at_limit = drive_client(CLIENT_STREAM_LIMIT, &node_streams(2), 2, &[]);
    assert_eq!(
        (at_limit.accepted_streams, at_limit.outbound_streams),
        (2, 2)
    );
    assert!(!at_limit.ended_before_eof);
    // A third node stream is the fifth stream of the table: refused at its header.
    let after = data(SYN, 6, b"s");
    let over = drive_client(CLIENT_STREAM_LIMIT, &node_streams(2), 2, &after);
    assert_eq!((over.accepted_streams, over.outbound_streams), (2, 2));
    assert!(over.written_bytes > at_limit.written_bytes);
}

#[test]
fn a_client_opens_no_more_streams_than_the_limit() {
    let four = drive_client(CLIENT_STREAM_LIMIT, &[], 4, &[]);
    assert_eq!(four.outbound_streams, 4);
    let five = drive_client(CLIENT_STREAM_LIMIT, &[], 5, &[]);
    assert_eq!(five.outbound_streams, 4);
}

#[test]
fn a_node_that_holds_the_whole_limit_leaves_the_client_no_request() {
    // Availability against a node the client chose, which can refuse the request anyway.
    let held = drive_client(CLIENT_STREAM_LIMIT, &node_streams(4), 1, &[]);
    assert_eq!((held.accepted_streams, held.outbound_streams), (4, 0));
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
