// SPDX-License-Identifier: AGPL-3.0-only
//! The asking end alone: what it hands out, what it refuses, and that it reads
//! no byte beyond the block it checks.

use std::{io, time::Duration};

use libp2p::futures::FutureExt as _;
use pigeon_proto::block_protocol::RangeError;

use super::{
    super::{
        AnswerFault, AnswerTimeouts, AnswerTimeoutsError, AskError, ReceivedBlock, ask_manifest,
        ask_range,
    },
    MILLISECOND, Received, assert_same, four_blocks, just_before,
    memory_stream::{Asked, MemoryStream, OtherEnd, Then, stream},
    range, receive,
    stand_in::Object,
    timeouts,
};

/// Asks for a range on a stream that has all it will ever give.
fn receive_now(stream: &mut MemoryStream, object: &Object, first: u64, count: u8) -> Received {
    let received = receive(stream, object, range(first, count)).now_or_never();
    received.expect("an end: the stream has one")
}

/// The answer `input` to a range, and the other end of its stream.
fn answered(object: &Object, first: u64, count: u8, input: Vec<u8>) -> (Received, OtherEnd) {
    let (mut stream, other) = stream(input, Then::End);
    (receive_now(&mut stream, object, first, count), other)
}

/// The answer `input` to a request for the manifest.
fn manifest_answered(input: Vec<u8>, then: Then) -> (Result<Vec<u8>, AskError>, OtherEnd) {
    let (mut stream, other) = stream(input, then);
    let object = four_blocks();
    let manifest = ask_manifest(&mut stream, object.root(), &timeouts()).now_or_never();
    (manifest.expect("an end: the stream has one"), other)
}

/// Whether the answer was refused because of this block.
fn is_wrong_block(error: Option<&AskError>, wrong: u64) -> bool {
    matches!(error, Some(AskError::Fault(AnswerFault::WrongBlock(index))) if *index == wrong)
}

#[tokio::test(start_paused = true)]
async fn verified_blocks_come_with_index_and_last_flag() {
    let alone = Object::new(1, 18, 1);
    for (object, first, count, flags) in [
        (four_blocks(), 2, 2, vec![(2, false), (3, true)]),
        (four_blocks(), 1, 2, vec![(1, false), (2, false)]),
        (four_blocks(), 3, 1, vec![(3, true)]),
        (alone, 0, 1, vec![(0, true)]),
    ] {
        // The stream stays open, so only the count of the range ends it.
        let answer = object.answer(first, count.into());
        let (mut stream, other) = stream(answer.clone(), Then::Wait);
        let (range, timeouts) = (range(first, count), timeouts());
        let asked = ask_range(&mut stream, object.root(), range, &object, &timeouts);
        let mut receiving = asked.now_or_never().expect("a sent request").unwrap();

        let mut blocks: Vec<ReceivedBlock> = Vec::new();
        let mut sent = 0;
        for index in first..first + u64::from(count) {
            let block = receiving.next().now_or_never().expect("a whole block");
            blocks.extend(block.unwrap());
            sent += object.answer(index, 1).len();
            assert_eq!(other.read(), sent, "bytes read for block {index}");
        }
        let got: Vec<_> = blocks
            .iter()
            .map(|block| (block.index(), block.is_last()))
            .collect();
        assert_eq!(got, flags);
        assert_eq!(other.arrived(), object.range_request(first, count));
        for block in &blocks {
            assert_eq!(*block.leaf_hash(), Object::leaf_hash(block.index()));
            assert_same(block.bytes(), &object.block(block.index()));
        }
        let end = receiving.next().now_or_never();
        assert!(matches!(end, Some(Ok(None))), "{end:?}");
        assert_eq!(other.read(), answer.len());
    }
}

/// Also when the caller asks for nothing more on the stream, so a path that brought all
/// that was left did its work (ADR 0040 section 2.9).
#[tokio::test(start_paused = true)]
async fn a_range_is_one_progress_of_its_stream_with_its_last_block() {
    let object = four_blocks();
    let (mut stream, other) = stream(object.answer(1, 3), Then::Wait);
    let (range, timeouts) = (range(1, 3), timeouts());
    let asked = ask_range(&mut stream, object.root(), range, &object, &timeouts);
    let mut receiving = asked.now_or_never().expect("a sent request").unwrap();
    let mut reports = Vec::new();
    for _ in 0..4 {
        receiving.next().now_or_never().expect("no wait").unwrap();
        reports.push(other.progress().len());
    }
    assert_eq!(reports, [0, 0, 1, 1]);
}

#[tokio::test(start_paused = true)]
async fn a_block_that_the_verifier_refuses_is_not_handed_out_and_nothing_more_is_read() {
    let object = four_blocks();
    for wrong in [0, 1, 3] {
        let before = object.answer(0, wrong).len();
        let end = object.answer(0, wrong + 1).len();
        // The last byte of the block, then the first one of its proof.
        for changed in [end - 1, before + 1] {
            let mut input = object.answer(0, 4);
            input[changed] ^= 1;
            let (received, other) = answered(&object, 0, 4, input);
            let good: Vec<u64> = (0..wrong).collect();
            assert_eq!(received.indices(), good, "block {wrong} is wrong");
            assert!(
                is_wrong_block(received.error.as_ref(), wrong),
                "{:?}",
                received.error
            );
            assert_eq!(other.read(), end, "block {wrong}: bytes read");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_block_of_another_place_a_repeated_block_and_a_block_not_asked_for_are_refused() {
    let object = four_blocks();
    let block = |index| object.answer(index, 1);
    for (name, input, good) in [
        ("another place", [block(0), block(2), block(1)], vec![0]),
        ("repeated", [block(0), block(0), block(1)], vec![0]),
        ("not asked for", [block(1), block(2), block(3)], vec![]),
    ] {
        let (received, _) = answered(&object, 0, 3, input.concat());
        assert_eq!(received.indices(), good, "{name}");
        let wrong = good.len() as u64;
        assert!(
            is_wrong_block(received.error.as_ref(), wrong),
            "{name}: {:?}",
            received.error
        );
    }
    // The right blocks of another object.
    let other = Object::new(5, 16, 3 * 65_536 + 4);
    let (received, _) = answered(&object, 3, 1, [other.answer(3, 1), vec![3]].concat());
    assert!(received.blocks.is_empty(), "{:?}", received.blocks);
    assert!(is_wrong_block(received.error.as_ref(), 3));
}

#[tokio::test(start_paused = true)]
async fn bytes_after_the_last_block_are_never_part_of_a_range() {
    let object = four_blocks();
    let whole = object.answer(0, 2);
    let with = |extra: Vec<u8>| stream([whole.clone(), extra].concat(), Then::End);

    // A block more than the range has: the next answer begins with it.
    let (mut one_more, other) = with(object.answer(2, 1));
    let received = receive_now(&mut one_more, &object, 0, 2);
    assert_eq!(received.indices(), [0, 1]);
    assert!(received.error.is_none(), "{:?}", received.error);
    assert_eq!(other.read(), whole.len());
    let received = receive_now(&mut one_more, &object, 1, 1);
    assert!(received.blocks.is_empty(), "{:?}", received.blocks);
    assert!(is_wrong_block(received.error.as_ref(), 1));

    // A byte more: it stands where the next answer has its code.
    let (mut one_byte, other) = with(vec![0x07]);
    receive_now(&mut one_byte, &object, 0, 2);
    assert_eq!(other.read(), whole.len());
    let received = receive_now(&mut one_byte, &object, 2, 1);
    let error = received.error;
    assert!(
        matches!(error, Some(AskError::Fault(AnswerFault::UnknownCode(0x07)))),
        "{error:?}"
    );
}

/// Whether `error` is the outcome of an answer code.
fn is_outcome_of(code: u8, error: &AskError) -> bool {
    match code {
        0x01 => matches!(error, AskError::Busy { ended: false }),
        0x02 => matches!(error, AskError::Fault(AnswerFault::NotUnderstood)),
        0x03 => matches!(error, AskError::Unavailable),
        0x04 => matches!(error, AskError::Fault(AnswerFault::BadRange)),
        _ => matches!(error, AskError::Fault(AnswerFault::UnknownCode(got)) if *got == code),
    }
}

#[tokio::test(start_paused = true)]
async fn every_code_has_its_outcome() {
    let object = four_blocks();
    for code in [0x01, 0x02, 0x03, 0x04, 0x05, 0x80, 0xff] {
        // Enough bytes follow for a reader that does not look at the code.
        let rest = [vec![code], object.answer(1, 1)].concat();
        for good in [0, 1] {
            let before = object.answer(0, good);
            let input = [before.clone(), rest.clone()].concat();
            let (received, other) = answered(&object, 0, 2, input);
            assert_eq!(received.blocks.len() as u64, good, "code {code}");
            let error = received.error.expect("a range that is not whole");
            assert!(is_outcome_of(code, &error), "code {code}: {error:?}");
            assert_eq!(other.read(), before.len() + 1, "code {code}: bytes read");
        }
        let (manifest, other) = manifest_answered(rest, Then::End);
        let error = manifest.expect_err("no manifest after another code");
        assert!(is_outcome_of(code, &error), "code {code}: {error:?}");
        assert_eq!(other.read(), 1, "code {code}: bytes read");
    }
}

#[tokio::test(start_paused = true)]
async fn no_buffer_is_made_before_the_code_and_none_above_the_block() {
    let object = four_blocks();
    let the_code = Asked { at: 0, len: 1 };
    let (_, other) = answered(&object, 0, 4, [vec![0x03], vec![0; 1000]].concat());
    assert_eq!(other.asked(), [the_code]);
    let (_, other) = manifest_answered([vec![0x03], vec![0; 1000]].concat(), Then::End);
    assert_eq!(other.asked(), [the_code]);

    // Every read stays inside one part of the answer: the code, then the proof
    // and the block. The last block is the short one.
    let (received, other) = answered(&object, 0, 4, object.answer(0, 4));
    assert!(received.error.is_none(), "{:?}", received.error);
    let mut parts = Vec::new();
    for index in 0..4 {
        let start = object.answer(0, index).len();
        parts.push(start..start + 1);
        parts.push(start + 1..object.answer(0, index + 1).len());
    }
    for Asked { at, len } in other.asked() {
        let part = parts.iter().find(|part| part.contains(&at));
        let end = part.expect("a read inside the answer").end;
        assert!(at + len <= end, "{len} bytes at {at}, of a part to {end}");
    }

    // The manifest: its code, its length, then no more than that length.
    let (_, other) = manifest_answered(object.manifest_answer(), Then::End);
    let mut asked = other.asked();
    assert_eq!(asked.remove(0), the_code);
    assert_eq!(asked.remove(0), Asked { at: 1, len: 1 });
    assert!(
        asked.iter().all(|read| read.at + read.len <= 44),
        "{asked:?}"
    );
}

/// Whether an answer ended inside with this error of the stream.
fn is_interrupted(error: Option<&AskError>, kind: io::ErrorKind) -> bool {
    matches!(error, Some(AskError::Interrupted(error)) if error.kind() == kind)
}

#[tokio::test(start_paused = true)]
async fn an_end_before_the_first_byte_is_busy_and_never_an_empty_answer() {
    let object = four_blocks();
    let (received, _) = answered(&object, 0, 2, Vec::new());
    let error = received.error;
    assert!(
        matches!(error, Some(AskError::Busy { ended: true })),
        "{error:?}"
    );
    let (manifest, _) = manifest_answered(Vec::new(), Then::End);
    assert!(
        matches!(manifest, Err(AskError::Busy { ended: true })),
        "{manifest:?}"
    );

    // Later it is an answer that broke off, also between two blocks.
    let whole = object.answer(0, 2);
    let first = object.answer(0, 1).len();
    for (len, good) in [
        (1, 0),
        (40, 0),
        (first - 1, 0),
        (first, 1),
        (first + 1, 1),
        (whole.len() - 1, 1),
    ] {
        let (received, _) = answered(&object, 0, 2, whole[..len].to_vec());
        assert_eq!(received.blocks.len(), good, "{len} bytes");
        assert!(
            is_interrupted(received.error.as_ref(), io::ErrorKind::UnexpectedEof),
            "{len} bytes: {:?}",
            received.error
        );
    }
    let manifest = object.manifest_answer();
    for len in [1, 2, 43] {
        let (cut, _) = manifest_answered(manifest[..len].to_vec(), Then::End);
        let error = cut.expect_err("no manifest from a part of it");
        assert!(
            is_interrupted(Some(&error), io::ErrorKind::UnexpectedEof),
            "{len} bytes: {error:?}"
        );
    }

    // A reset is no clean end, also in front of the first byte.
    let (reset, _) = manifest_answered(Vec::new(), Then::Reset);
    let error = reset.expect_err("no manifest from a reset stream");
    assert!(
        is_interrupted(Some(&error), io::ErrorKind::ConnectionReset),
        "{error:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_manifest_of_length_0_or_65_is_refused_before_it_is_read() {
    for len in [0, 65, 255_u8] {
        let input = [vec![0x00, len], vec![0x5a; usize::from(len)]].concat();
        let (manifest, other) = manifest_answered(input, Then::End);
        assert!(
            matches!(
                manifest,
                Err(AskError::Fault(AnswerFault::ManifestLength(got))) if got == len
            ),
            "{len}: {manifest:?}"
        );
        assert_eq!(other.read(), 2, "{len}: bytes read");
    }
    // Any length between is handed on: a later version is refused by its version.
    for len in [1, 42, 64_u8] {
        let bytes = vec![0x5a; usize::from(len)];
        let input = [vec![0x00, len], bytes.clone(), vec![0xff]].concat();
        let (manifest, other) = manifest_answered(input, Then::End);
        assert_eq!(manifest.ok(), Some(bytes), "{len}");
        assert_eq!(other.read(), 2 + usize::from(len), "{len}: bytes read");
        assert_eq!(other.arrived(), four_blocks().manifest_request());
    }
}

#[tokio::test(start_paused = true)]
async fn a_wrong_range_is_refused_before_anything_is_sent() {
    let large_blocks = Object::new(20, 20, 1 << 30);
    for (object, first, count, refusal) in [
        (four_blocks(), 0, 5, RangeError::PastObject),
        (four_blocks(), 3, 2, RangeError::PastObject),
        (four_blocks(), 4, 1, RangeError::PastObject),
        (large_blocks, 0, 5, RangeError::TooManyBytes),
    ] {
        let (received, other) = answered(&object, first, count, vec![0x00; 100]);
        assert_eq!(other.written(), [], "{count} blocks from {first}");
        assert_eq!(other.read(), 0, "{count} blocks from {first}");
        let error = received.error;
        assert!(
            matches!(error, Some(AskError::Range(got)) if got == refusal),
            "{count} blocks from {first}: {error:?}"
        );
    }
}

#[test]
fn the_timeouts_are_refused_outside_their_bounds() {
    let seconds = Duration::from_secs;
    for (first_byte, block, refusal) in [
        (
            just_before(seconds(5)),
            seconds(30),
            AnswerTimeoutsError::FirstByte,
        ),
        (
            seconds(30) + MILLISECOND,
            seconds(30),
            AnswerTimeoutsError::FirstByte,
        ),
        (
            seconds(10),
            just_before(seconds(10)),
            AnswerTimeoutsError::Block,
        ),
        (
            seconds(10),
            seconds(120) + MILLISECOND,
            AnswerTimeoutsError::Block,
        ),
    ] {
        assert_eq!(
            AnswerTimeouts::new(first_byte, block),
            Err(refusal),
            "{first_byte:?}, {block:?}"
        );
    }
    for (first_byte, block) in [(5, 10), (30, 120)] {
        let timeouts = AnswerTimeouts::new(seconds(first_byte), seconds(block)).unwrap();
        assert_eq!(timeouts.first_byte(), seconds(first_byte));
        assert_eq!(timeouts.block(), seconds(block));
    }
    let default = AnswerTimeouts::default();
    assert_eq!(default.first_byte(), seconds(10));
    assert_eq!(default.block(), seconds(30));
    for (error, range) in [
        (AnswerTimeoutsError::FirstByte, "5 to 30 seconds"),
        (AnswerTimeoutsError::Block, "10 to 120 seconds"),
    ] {
        assert!(error.to_string().contains(range), "{error}");
    }
}
