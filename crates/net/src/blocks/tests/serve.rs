// SPDX-License-Identifier: AGPL-3.0-only
//! The serving end alone: which bytes it sends, which calls it makes, and what
//! it leaves unread.

use std::{io, pin::pin};

use libp2p::futures::FutureExt as _;
use pigeon_proto::block_protocol::BlockRequest;

use super::{
    super::{Refusal, serve},
    assert_same, four_blocks,
    memory_stream::{Then, stream},
    range,
    stand_in::{Call, Flaw, Object, Shelf},
};

/// 64 KiB.
const COPY: usize = 65_536;

/// What a stream saw while its requests were served.
struct Outcome {
    /// `None` when the server waits for something that never comes.
    result: Option<io::Result<()>>,
    arrived: Vec<u8>,
    written: Vec<u8>,
    read: usize,
    dropped: bool,
}

impl Outcome {
    fn ended_well(&self) -> bool {
        matches!(self.result, Some(Ok(()))) && self.dropped
    }

    fn ended_with(&self, kind: io::ErrorKind) -> bool {
        matches!(&self.result, Some(Err(error)) if error.kind() == kind) && self.dropped
    }
}

/// Serves the requests in `input`, after which the other end ends the stream.
fn serve_all(shelf: &Shelf, input: Vec<u8>) -> Outcome {
    let (stream, other) = stream(input, Then::End);
    let result = serve(stream, shelf).now_or_never();
    Outcome {
        result,
        arrived: other.arrived(),
        written: other.written(),
        read: other.read(),
        dropped: other.is_dropped(),
    }
}

/// The admission of the manifest request of `object`.
fn admits_manifest(object: &Object) -> Call {
    Call::Admit(BlockRequest::Manifest(*object.root()))
}

/// The admission of a range request of `object`.
fn admits_range(object: &Object, first: u64, count: u8) -> Call {
    Call::Admit(BlockRequest::Range(*object.root(), range(first, count)))
}

#[test]
fn a_range_is_answered_block_by_block_with_the_proof_in_front() {
    let object = four_blocks();
    for (first, count) in [(1, 2), (3, 1), (0, 4)] {
        let shelf = Shelf::of(&[&object]);
        let served = serve_all(&shelf, object.range_request(first, count));
        assert_same(&served.arrived, &object.answer(first, count.into()));
        assert!(served.ended_well(), "{:?}", served.result);

        let calls = shelf.calls();
        assert_eq!(calls[0], admits_range(&object, first, count));
        for index in first..first + u64::from(count) {
            // The budget of a block is taken before anything of it is read.
            let of_block = calls.iter().find(|call| call.block() == Some(index));
            assert_eq!(of_block, Some(&Call::StoredLen(index)));
        }
    }
    let alone = Object::new(1, 18, 1);
    let served = serve_all(&Shelf::of(&[&alone]), alone.range_request(0, 1));
    assert_same(&served.arrived, &alone.answer(0, 1));
}

#[test]
fn a_manifest_is_answered_with_its_length() {
    let object = four_blocks();
    let shelf = Shelf::of(&[&object]);
    let served = serve_all(&shelf, object.manifest_request());
    assert_eq!(served.arrived.len(), 44, "{:?}", served.arrived);
    assert_eq!(served.arrived[..2], [0x00, 42]);
    assert_same(&served.arrived, &object.manifest_answer());
    assert_eq!(shelf.calls(), [admits_manifest(&object)]);
    assert!(served.ended_well(), "{:?}", served.result);
}

#[test]
fn an_unknown_kind_is_answered_and_the_stream_ends() {
    let object = four_blocks();
    for kind in [0x00, 0x03, 0xff] {
        let shelf = Shelf::of(&[&object]);
        let input = [vec![kind], object.manifest_request()].concat();
        let served = serve_all(&shelf, input);
        assert_eq!(served.arrived, [0x02], "kind {kind}");
        assert_eq!(served.read, 1, "kind {kind}: bytes read");
        assert_eq!(shelf.calls(), []);
        assert!(served.ended_well(), "{:?}", served.result);
    }
}

#[test]
fn a_range_that_no_object_allows_asks_the_provider_nothing() {
    let object = four_blocks();
    for (first, count) in [(0, 0), (0, 65), (0, 255), (u64::MAX, 1), (u64::MAX - 1, 2)] {
        let shelf = Shelf::of(&[&object]);
        let refused = object.range_request(first, count);
        let served = serve_all(&shelf, [refused, object.manifest_request()].concat());
        let expected = [vec![0x04], object.manifest_answer()].concat();
        assert_eq!(served.arrived, expected, "{count} from {first}");
        assert_eq!(shelf.calls(), [admits_manifest(&object)]);
        assert!(served.ended_well(), "{:?}", served.result);
    }
}

#[test]
fn a_range_past_the_object_or_above_4_mib_reads_no_block() {
    let large_blocks = Object::new(20, 20, 1 << 30);
    for (object, first, count) in [
        (four_blocks(), 0, 5),
        (four_blocks(), 3, 2),
        (four_blocks(), 4, 1),
        (four_blocks(), u64::MAX - 1, 1),
        (large_blocks, 0, 5),
    ] {
        let shelf = Shelf::of(&[&object]);
        let refused = object.range_request(first, count);
        let served = serve_all(&shelf, [refused, object.manifest_request()].concat());
        let expected = [vec![0x04], object.manifest_answer()].concat();
        assert_eq!(served.arrived, expected, "{count} from {first}");
        assert_eq!(
            shelf.calls(),
            [
                admits_range(&object, first, count),
                admits_manifest(&object)
            ]
        );
        assert!(served.ended_well(), "{:?}", served.result);
    }
}

#[test]
fn busy_and_unavailable_send_one_byte_and_the_next_request_is_served() {
    let object = four_blocks();
    let unknown = Object::new(5, 16, 1);
    let shelf = Shelf::of(&[&object]).refusing(&[
        Refusal::Busy,
        Refusal::Unavailable,
        Refusal::Unavailable,
        Refusal::Busy,
    ]);
    let input = [
        object.range_request(0, 1),
        object.range_request(0, 1),
        object.manifest_request(),
        object.manifest_request(),
        unknown.range_request(0, 1),
        object.manifest_request(),
    ]
    .concat();
    let served = serve_all(&shelf, input);
    let refusals = vec![0x01, 0x03, 0x03, 0x01, 0x03];
    assert_eq!(
        served.arrived,
        [refusals, object.manifest_answer()].concat()
    );
    assert_eq!(
        shelf.calls(),
        [
            admits_range(&object, 0, 1),
            admits_range(&object, 0, 1),
            admits_manifest(&object),
            admits_manifest(&object),
            admits_range(&unknown, 0, 1),
            admits_manifest(&object),
        ]
    );
    assert!(served.ended_well(), "{:?}", served.result);
}

#[test]
fn a_refusal_in_the_middle_ends_the_answer_at_a_block() {
    let object = four_blocks();
    for (refusal, code) in [(Refusal::Busy, 0x01), (Refusal::Unavailable, 0x03)] {
        let shelf = Shelf::of(&[&object]).with_flaw(2, Flaw::Refused(refusal));
        let input = [object.range_request(0, 4), object.manifest_request()].concat();
        let served = serve_all(&shelf, input);
        let expected = [object.answer(0, 2), vec![code], object.manifest_answer()].concat();
        assert_same(&served.arrived, &expected);
        let after: Vec<Call> = shelf
            .calls()
            .into_iter()
            .filter(|call| call.block() >= Some(2))
            .collect();
        assert_eq!(after, [Call::StoredLen(2)]);
        assert!(served.ended_well(), "{:?}", served.result);
    }
}

#[test]
fn a_stored_block_of_a_wrong_length_is_unavailable() {
    let object = four_blocks();
    // Block, its flaw: one byte less and one more, also of the short last one.
    for (index, flaw) in [
        (1, Flaw::Len(65_535)),
        (1, Flaw::Len(65_537)),
        (3, Flaw::Len(4)),
        (3, Flaw::Len(6)),
        (1, Flaw::ProofLen(63)),
        (1, Flaw::ProofLen(65)),
        (1, Flaw::ProofLen(0)),
    ] {
        let shelf = Shelf::of(&[&object]).with_flaw(index, flaw);
        let input = [object.range_request(0, 4), object.manifest_request()].concat();
        let served = serve_all(&shelf, input);
        let expected = [
            object.answer(0, index),
            vec![0x03],
            object.manifest_answer(),
        ]
        .concat();
        assert_same(&served.arrived, &expected);
        let reads = shelf
            .calls()
            .into_iter()
            .filter(|call| matches!(call, Call::Read { index: read, .. } if *read == index))
            .count();
        assert_eq!(reads, 0, "{flaw:?}: reads of the block");
        assert!(served.ended_well(), "{:?}", served.result);
    }
}

#[test]
fn a_read_error_after_the_code_ends_the_stream_and_fills_nothing_in() {
    // Blocks of 256 KiB; the second one breaks in its middle.
    let object = Object::new(18, 18, 3 << 18);
    let whole = object.answer(0, 2);
    let good = object.answer(0, 1).len() + 1 + object.proof(1).len() + (1 << 17);
    for flaw in [Flaw::Unreadable(1 << 17), Flaw::EndsAt(1 << 17)] {
        let shelf = Shelf::of(&[&object]).with_flaw(1, flaw);
        let input = [object.range_request(0, 3), object.manifest_request()].concat();
        let served = serve_all(&shelf, input);
        assert!(
            served.written.len() > object.answer(0, 1).len(),
            "{flaw:?}: {} bytes",
            served.written.len()
        );
        assert!(
            served.written.len() <= good,
            "{flaw:?}: {} bytes",
            served.written.len()
        );
        assert_same(&served.written, &whole[..served.written.len()]);
        assert!(
            matches!(served.result, Some(Err(_))) && served.dropped,
            "{flaw:?}: {:?}",
            served.result
        );
        assert_eq!(served.read, 42, "{flaw:?}: the next request was read");
    }
}

#[test]
fn half_a_request_gets_no_answer() {
    let object = four_blocks();
    let (manifest, range) = (object.manifest_request(), object.range_request(0, 1));
    for half in [
        &manifest[..1],
        &manifest[..32],
        &range[..1],
        &range[..33],
        &range[..41],
    ] {
        let shelf = Shelf::of(&[&object]);
        let served = serve_all(&shelf, half.to_vec());
        assert_eq!(served.written, [], "{} bytes of a request", half.len());
        assert_eq!(shelf.calls(), []);
        assert!(
            served.ended_with(io::ErrorKind::UnexpectedEof),
            "{} bytes of a request: {:?}",
            half.len(),
            served.result
        );
    }
    // An end between two requests is the normal one.
    let served = serve_all(&Shelf::of(&[&object]), Vec::new());
    assert_eq!(served.written, []);
    assert!(served.ended_well(), "{:?}", served.result);
}

#[test]
fn the_next_request_waits_until_the_answer_is_whole() {
    let object = four_blocks();
    let shelf = Shelf::of(&[&object]);
    let input = [object.range_request(0, 2), object.manifest_request()].concat();
    let (stream, other) = stream(input, Then::End);
    let mut serving = pin!(serve(stream, &shelf));
    let answer = object.answer(0, 2);
    for room in [0, 1, 100, 65_600, 131_000, answer.len() - 1] {
        other.set_room(room);
        let result = serving.as_mut().now_or_never();
        assert_eq!(other.read(), 42, "bytes read with room for {room}");
        assert!(result.is_none(), "{result:?} with room for {room}");
        assert_eq!(shelf.calls()[0], admits_range(&object, 0, 2));
        assert!(!shelf.calls().contains(&admits_manifest(&object)));
    }
    other.set_room(usize::MAX);
    let result = serving.as_mut().now_or_never();
    assert!(matches!(result, Some(Ok(()))), "{result:?}");
    let expected = [answer, object.manifest_answer()].concat();
    assert_same(&other.arrived(), &expected);
}

#[test]
fn a_block_is_copied_through_64_kib() {
    // One block of 1 MiB, then one of 64 KiB and a byte.
    let object = Object::new(20, 20, (1 << 20) + 65_537);
    let shelf = Shelf::of(&[&object]);
    let served = serve_all(&shelf, object.range_request(0, 2));
    let largest = shelf
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::Read { len, .. } => Some(len),
            _ => None,
        })
        .max();
    assert_eq!(largest, Some(COPY));
    assert_same(&served.arrived, &object.answer(0, 2));
    assert!(served.ended_well(), "{:?}", served.result);
}
