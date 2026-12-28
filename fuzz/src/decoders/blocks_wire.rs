// SPDX-License-Identifier: AGPL-3.0-only
//! Family F15, `/pigeon/blocks/1` (ADR 0009 section 2.9): the readers of `pigeon-net` below both
//! ends of the block protocol, over a stream of fuzzed bytes. The serving end reads a request; the
//! asking end reads the answer to a range, each block checked by the real verifier of
//! `pigeon-crypto`, and the answer to a request for a manifest.
//!
//! The readers take their lengths from the protocol and from the manifest they hold, so each must
//! leave every later byte of the stream unread (oracle C2, with the exact length as its bound). A
//! block that is handed out must be the block of the seed object at that index (oracle C12).

use std::sync::LazyLock;

use libp2p::futures::io::Cursor;
use pigeon_crypto::object_blocks::build::ObjectBuilder;
use pigeon_crypto::object_blocks::{RangeVerifier, VerifiedManifest};
use pigeon_net::blocks::{
    AnswerFault, AskError, BlockVerifier, RangeReader, ReceivedBlock, read_answer_code,
    read_manifest, read_request,
};
use pigeon_proto::block_protocol::{AnswerCode, BlockRange, BlockRequest, RequestKind};
use pigeon_proto::object_manifest::{BlockSize, OBJECT_HASH_BYTES, ObjectManifest};

use super::{Verdict, breach, check_agreement, check_read_bound, pick, ready, same_bytes, seed};
use crate::breach::harness_fault;

/// The decoders, in selector order.
pub const DECODERS: [&str; 4] = [
    "blocks::read_request",
    "blocks::RangeReader over an object of one block",
    "blocks::RangeReader over an object of 64 KiB and one byte",
    "blocks::read_answer_code + read_manifest",
];

/// Runs the decoder byte 0 picks on the rest; `None` for an empty input.
#[must_use]
pub fn run(bytes: &[u8]) -> Option<Verdict> {
    let (&selector, input) = bytes.split_first()?;
    let (index, decoder) = pick(selector, &DECODERS);
    let accepted = match index {
        0 => request(decoder, input),
        1 => range_answer(decoder, input, &ONE_BLOCK),
        2 => range_answer(decoder, input, &TWO_BLOCKS),
        _ => manifest_answer(decoder, input, &TWO_BLOCKS),
    };
    Some(Verdict { decoder, accepted })
}

/// An object with its real manifest and the whole answer to a request for all its blocks.
struct SeedObject {
    manifest: VerifiedManifest,
    blocks: Vec<Vec<u8>>,
    /// For each block its code, its proof and the block.
    answers: Vec<Vec<u8>>,
}

static ONE_BLOCK: LazyLock<SeedObject> = LazyLock::new(|| SeedObject::of(&[0x5a; 40]));

static TWO_BLOCKS: LazyLock<SeedObject> = LazyLock::new(|| {
    let bytes: Vec<u8> = (0..=250_u8).cycle().take((64 << 10) + 1).collect();
    SeedObject::of(&bytes)
});

impl SeedObject {
    /// The object of `bytes` in blocks of 64 KiB, made by the product.
    fn of(bytes: &[u8]) -> Self {
        let blocks: Vec<Vec<u8>> = bytes.chunks(64 << 10).map(<[u8]>::to_vec).collect();
        let mut builder = ObjectBuilder::new(BlockSize::MIN);
        for block in &blocks {
            if builder.push(block).is_err() {
                harness_fault("a block of the seed object was refused");
            }
        }
        let Ok((manifest, tree)) = builder.finish() else {
            harness_fault("the seed object has no block");
        };
        let answers = (0_u64..).zip(&blocks).map(|(index, block)| {
            let Some(proof) = tree.proof(index) else {
                harness_fault("a block of the seed object has no proof");
            };
            [&[AnswerCode::Follows.as_byte()][..], &proof, block].concat()
        });
        let answers = answers.collect();
        Self {
            manifest,
            blocks,
            answers,
        }
    }

    /// The range of all its blocks.
    fn range(&self) -> BlockRange {
        let count = u8::try_from(self.blocks.len()).ok();
        let Some(Ok(range)) = count.map(|count| BlockRange::new(0, count)) else {
            harness_fault("the seed object is longer than one range");
        };
        range
    }
}

impl BlockVerifier for SeedObject {
    type Range = RangeVerifier;

    fn manifest(&self) -> &ObjectManifest {
        self.manifest.manifest()
    }

    fn range(&self, first: u64, count: u64) -> Option<RangeVerifier> {
        self.manifest.range(first, count).ok()
    }

    fn accept(
        &self,
        range: &mut RangeVerifier,
        proof: &[u8],
        block: &[u8],
    ) -> Option<[u8; OBJECT_HASH_BYTES]> {
        let verified = range.accept(proof, block).ok()?;
        Some(*verified.leaf_hash())
    }
}

/// The request reader: it takes the length of the kind and no byte more, one byte of an unknown
/// kind, and it accepts only the one encoding of the request (oracles C2, C4 and C1).
fn request(decoder: &'static str, input: &[u8]) -> bool {
    let kind = input.first().copied().and_then(RequestKind::from_byte);
    let length = kind.map_or(1, RequestKind::request_len);
    let mut stream = Cursor::new(input);
    let read = ready(read_request(&mut stream));
    check_read_bound(decoder, stream.position(), length as u64);
    check_agreement(
        decoder,
        read.is_ok() == (input.is_empty() || input.len() >= length),
        "the request reader and the length of the kind disagree",
    );
    let Ok(Some(Ok(request))) = read else {
        return false;
    };
    same_bytes(decoder, &request.encode(), &input[..length]);
    true
}

/// The answer to a request for every block of `object`: accepted when the whole range came. Each
/// block that is handed out is the one of the object (oracle C12), the reader stops at the last
/// byte that its outcome needs (C2), and after an error it reads nothing more.
fn range_answer(decoder: &'static str, input: &[u8], object: &SeedObject) -> bool {
    let mut stream = Cursor::new(input);
    let Ok(mut answer) = RangeReader::new(&mut stream, object.range(), object) else {
        harness_fault("the seed object refused its own range");
    };
    let mut handed_out = 0;
    let end = loop {
        match ready(answer.next()) {
            Ok(Some(block)) => {
                check_block(decoder, &block, handed_out, &object.blocks);
                handed_out += 1;
            }
            Ok(None) => break None,
            Err(error) => {
                check_agreement(
                    decoder,
                    ready(answer.next()).is_err(),
                    "an answer went on after its error",
                );
                break Some(error);
            }
        }
    };
    let before: usize = object.answers.iter().take(handed_out).map(Vec::len).sum();
    let last = match &end {
        None => 0,
        Some(error) if is_outcome_of_a_code(error) => 1,
        Some(_) => object.answers.get(handed_out).map_or(0, Vec::len),
    };
    check_read_bound(decoder, stream.position(), (before + last) as u64);
    if end.is_some() {
        return false;
    }
    check_agreement(
        decoder,
        handed_out == object.blocks.len(),
        "an answer ended before its last block",
    );
    same_bytes(decoder, &object.answers.concat(), &input[..before]);
    true
}

/// Whether the reader stopped at a code, so that nothing after that byte may be read.
const fn is_outcome_of_a_code(error: &AskError) -> bool {
    match error {
        AskError::Busy { .. } | AskError::Unavailable => true,
        AskError::Fault(fault) => matches!(
            fault,
            AnswerFault::NotUnderstood | AnswerFault::BadRange | AnswerFault::UnknownCode(_)
        ),
        AskError::Range(_) | AskError::TimedOut | AskError::Interrupted(_) => false,
    }
}

/// Oracle C12: the block that was handed out as number `expected` is the block of the object there,
/// with its index and its last flag.
///
/// # Panics
///
/// With a HIGH breach when it is another one.
pub fn check_block(
    decoder: &'static str,
    block: &ReceivedBlock,
    expected: usize,
    blocks: &[Vec<u8>],
) {
    let is_right = block.index() == expected as u64
        && blocks
            .get(expected)
            .is_some_and(|bytes| bytes == block.bytes())
        && block.is_last() == (expected + 1 == blocks.len());
    if !is_right {
        breach(
            "C12",
            decoder,
            &format!("block {expected} of an answer is not the block of the object"),
        );
    }
}

/// The answer to a request for the manifest of `object`: accepted when the bytes open under its
/// object root, and then they are its manifest (oracle C1).
fn manifest_answer(decoder: &'static str, input: &[u8], object: &SeedObject) -> bool {
    let mut stream = Cursor::new(input);
    let read = ready(async {
        read_answer_code(&mut stream).await?;
        read_manifest(&mut stream).await
    });
    let bound = match &read {
        Err(error) if is_outcome_of_a_code(error) => 1,
        Err(AskError::Fault(AnswerFault::ManifestLength(_))) => 2,
        _ => 2 + input.get(1).copied().map_or(0, usize::from),
    };
    check_read_bound(decoder, stream.position(), bound as u64);
    let Ok(bytes) = read else {
        return false;
    };
    let Ok(opened) = VerifiedManifest::open(object.manifest.object_root(), &bytes) else {
        return false;
    };
    let manifest = opened.manifest().encode();
    same_bytes(decoder, &manifest_answer_of(&manifest), &input[..bound]);
    same_bytes(decoder, &manifest, &object.manifest().encode());
    true
}

/// The answer that carries `manifest`: its code, its length, its bytes.
fn manifest_answer_of(manifest: &[u8]) -> Vec<u8> {
    let Ok(length) = u8::try_from(manifest.len()) else {
        harness_fault("a manifest is longer than its length byte");
    };
    [&[AnswerCode::Follows.as_byte(), length], manifest].concat()
}

/// The whole answer to the request for every block of the object of 64 KiB and one byte, and that
/// object's blocks, for the controls of the oracles.
#[must_use]
pub fn two_blocks() -> (Vec<u8>, Vec<Vec<u8>>) {
    (TWO_BLOCKS.answers.concat(), TWO_BLOCKS.blocks.clone())
}

/// The first block of the object of 64 KiB and one byte, received through the product.
#[must_use]
pub fn first_of_two_blocks() -> Option<ReceivedBlock> {
    let (answer, _) = two_blocks();
    let mut stream = Cursor::new(&answer[..]);
    let mut reader = RangeReader::new(&mut stream, TWO_BLOCKS.range(), &*TWO_BLOCKS).ok()?;
    ready(reader.next()).ok()?
}

/// The seeds of the family: both kinds of request, the whole answers, each code in place of an
/// answer and of the second block, the length bytes that are refused, and each whole message one
/// byte longer and one byte shorter.
#[must_use]
pub fn seeds() -> Vec<Vec<u8>> {
    let object = *TWO_BLOCKS.manifest.object_root();
    let [first, second] = &TWO_BLOCKS.answers[..] else {
        harness_fault("the object of 64 KiB and one byte has not two blocks");
    };
    let whole = [
        seed(0, &BlockRequest::Manifest(object).encode()),
        seed(0, &BlockRequest::Range(object, TWO_BLOCKS.range()).encode()),
        seed(1, &ONE_BLOCK.answers.concat()),
        seed(2, &TWO_BLOCKS.answers.concat()),
        seed(3, &manifest_answer_of(&TWO_BLOCKS.manifest().encode())),
    ];
    let mut seeds = Vec::new();
    for message in whole {
        seeds.push(message[..message.len() - 1].to_vec());
        seeds.push([&message[..], &[0x00]].concat());
        seeds.push(message);
    }
    for code in 0x01..=0x05 {
        for index in 1..=3 {
            seeds.push(seed(index, &[code]));
        }
        seeds.push(seed(2, &[&first[..], &[code]].concat()));
    }
    // The blocks in the wrong order, the lengths of no manifest, and a kind of no request.
    seeds.push(seed(2, &[&second[..], first].concat()));
    seeds.push(seed(3, &[&[0x00, 0], &[0x5a; 65][..]].concat()));
    seeds.push(seed(3, &[&[0x00, 65], &[0x5a; 65][..]].concat()));
    seeds.push(seed(0, &[&[0x03], &[0x5a; 41][..]].concat()));
    seeds
}
