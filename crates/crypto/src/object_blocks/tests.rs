// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the object root and of the check of each block (ADR 0009 section
//! 2.1), with real BLAKE3.
//!
//! The expected values have two sources outside this crate: the official BLAKE3
//! vectors (`blake3_official.txt`), and the manifests, object roots and proofs of
//! `object_manifest_oracle.py`, which uses no library (`object_manifest_v1.txt`).

use pigeon_proto::object_manifest::{BlockSize, Siblings};

use super::build::{BlockTree, ObjectBuilder};
use super::*;
use crate::work_count;

const OFFICIAL: &str = include_str!("../../tests/vectors/blake3_official.txt");
const FROZEN: &str = include_str!("../../tests/vectors/object_manifest_v1.txt");

/// 64 KiB, the smallest block size.
pub(super) const BLOCK: usize = 65_536;

/// An object of the frozen file, with its input built again.
struct FrozenObject {
    object: Vec<u8>,
    block_size: usize,
    manifest: Vec<u8>,
    root: ObjectRoot,
    /// The proof of each block.
    proofs: Vec<Vec<u8>>,
}

impl FrozenObject {
    fn open(&self) -> VerifiedManifest {
        VerifiedManifest::open(&self.root, &self.manifest).expect("a frozen manifest")
    }

    fn block(&self, index: usize) -> &[u8] {
        self.object
            .chunks(self.block_size)
            .nth(index)
            .expect("a block of the object")
    }
}

/// The input of every vector: byte `i` is `i mod 251`.
pub(super) fn pattern(len: usize) -> Vec<u8> {
    (0..=250).cycle().take(len).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn hash_from_hex(text: &str) -> [u8; 32] {
    from_hex(text).try_into().expect("32 bytes")
}

fn rows(file: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(' ').collect())
}

fn frozen_objects() -> Vec<FrozenObject> {
    let mut objects: Vec<FrozenObject> = Vec::new();
    for row in rows(FROZEN) {
        match row[..] {
            ["object", log2, len, manifest, root] => objects.push(FrozenObject {
                object: pattern(len.parse().expect("length")),
                block_size: 1 << log2.parse::<u32>().expect("log2"),
                manifest: from_hex(manifest),
                root: ObjectRoot::new(hash_from_hex(root)),
                proofs: Vec::new(),
            }),
            ["proof", index, hashes] => {
                let object = objects.last_mut().expect("an object row first");
                assert_eq!(index, object.proofs.len().to_string());
                object.proofs.push(from_hex(hashes.trim_start_matches('-')));
            }
            _ => panic!("unknown row {row:?}"),
        }
    }
    assert_eq!(objects.len(), 6);
    objects
}

/// The frozen object of six blocks of 64 KiB.
fn six_blocks() -> FrozenObject {
    frozen_objects().remove(4)
}

/// The manifest and the tree of `object` in blocks of 64 KiB.
fn build(object: &[u8]) -> (VerifiedManifest, BlockTree) {
    let mut builder = ObjectBuilder::new(BlockSize::MIN);
    for block in object.chunks(BLOCK) {
        builder.push(block).expect("a block");
    }
    builder.finish().expect("an object")
}

/// An object root over `manifest`, as its sender would name it.
fn root_over(manifest: &[u8]) -> ObjectRoot {
    let input = [b"pigeon.object-manifest.v1", manifest].concat();
    ObjectRoot::new(blake3::hash(&input).into())
}

fn hashed_bytes(step: impl FnOnce()) -> usize {
    work_count::reset();
    step();
    work_count::take().hashed_bytes
}

#[test]
fn official_vectors_through_the_block_tree() {
    let mut cases = 0;
    for row in rows(OFFICIAL) {
        let object = pattern(row[0].parse().expect("length"));
        let expected = hash_from_hex(row[1]);
        cases += 1;
        assert_eq!(blake3::hash(&object), expected, "{} bytes", object.len());
        // Blocks of 1 KiB, the smallest part of the tree, to 64 KiB.
        for block_size in (10..=16).map(|log2| 1_usize << log2) {
            let blocks: Vec<&[u8]> = object.chunks(block_size).collect();
            let leaves: Vec<_> = blocks
                .iter()
                .enumerate()
                .map(|(index, block)| {
                    let offset = (index * block_size) as u64;
                    tree_hash::block_hash(offset, blocks.len() == 1, block)
                })
                .collect();
            let tree = BlockTree::grow(leaves.clone());
            if object.is_empty() {
                assert_eq!(tree.root(), None);
                continue;
            }
            assert_eq!(tree.root(), Some(expected), "{} bytes", object.len());
            for (index, leaf) in (0..).zip(leaves) {
                let walk = Siblings::new(index, blocks.len() as u64 - 1);
                let proof = tree.proof(index).expect("a proof");
                assert_eq!(
                    tree_hash::climb(leaf, walk, &proof),
                    expected,
                    "block {index} of {block_size} bytes of {} bytes",
                    object.len()
                );
            }
        }
    }
    assert_eq!(cases, 35);
}

#[test]
fn frozen_object_roots() {
    for frozen in frozen_objects() {
        assert_eq!(object_root(&frozen.manifest), frozen.root);
        let opened = frozen.open();
        assert_eq!(*opened.object_root(), frozen.root);
        assert_eq!(opened.manifest().encode()[..], frozen.manifest);
    }
}

#[test]
fn every_block_of_the_frozen_objects_verifies() {
    for frozen in frozen_objects() {
        let manifest = frozen.open();
        let block_count = manifest.manifest().block_count();
        assert_eq!(block_count, frozen.proofs.len() as u64);
        let mut range = manifest.range(0, block_count).expect("the whole object");
        let blocks = frozen.object.chunks(frozen.block_size);
        for (index, (block, proof)) in (0..).zip(blocks.zip(&frozen.proofs)) {
            let verified = range.accept(proof, block).expect("a good block");
            assert_eq!(verified.index(), index);
            assert_eq!(verified.is_last(), index == block_count - 1);
            assert_eq!(verified.bytes(), block);
        }
    }
}

#[test]
fn a_block_is_hashed_once_with_one_join_for_each_hash_of_its_proof() {
    let frozen = six_blocks();
    let mut range = frozen.open().range(0, 1).expect("a range");
    let hashed = hashed_bytes(|| {
        assert!(range.accept(&frozen.proofs[0], frozen.block(0)).is_ok());
    });
    assert_eq!(hashed, BLOCK + 3 * 64);
}

#[test]
fn a_one_block_object_has_no_proof_and_is_root_finalised() {
    for frozen in frozen_objects().into_iter().take(2) {
        let manifest = frozen.open();
        let mut range = manifest.range(0, 1).expect("a range");
        let verified = range.accept(&[], &frozen.object).expect("the block");
        let whole: [u8; 32] = blake3::hash(&frozen.object).into();
        assert_eq!(*verified.leaf_hash(), whole);
        assert!(verified.is_last());
        let mut range = manifest.range(0, 1).expect("a range");
        assert_eq!(
            range.accept(&[0; 32], &frozen.object).err(),
            Some(BlockError::ProofLength)
        );
    }
}

#[test]
fn a_corrupt_block_and_a_corrupt_proof_are_refused() {
    let frozen = six_blocks();
    let manifest = frozen.open();
    let accept = |proof: &[u8], block: &[u8]| {
        let mut range = manifest.range(0, 1).expect("a range");
        range.accept(proof, block).err()
    };
    assert_eq!(accept(&frozen.proofs[0], frozen.block(0)), None);
    for offset in [0, BLOCK / 2, BLOCK - 1] {
        let mut block = frozen.block(0).to_vec();
        block[offset] ^= 1;
        assert_eq!(
            accept(&frozen.proofs[0], &block),
            Some(BlockError::HashMismatch),
            "byte {offset} of the block"
        );
    }
    for offset in [0, 31, 32, 63, 64, 95] {
        let mut proof = frozen.proofs[0].clone();
        proof[offset] ^= 1;
        assert_eq!(
            accept(&proof, frozen.block(0)),
            Some(BlockError::HashMismatch),
            "byte {offset} of the proof"
        );
    }
}

#[test]
fn reordered_blocks_are_refused() {
    let frozen = six_blocks();
    let mut range = frozen.open().range(0, 2).expect("a range");
    assert_eq!(
        range.accept(&frozen.proofs[1], frozen.block(1)).err(),
        Some(BlockError::HashMismatch)
    );
}

#[test]
fn two_blocks_with_equal_bytes_do_not_stand_for_each_other() {
    let (manifest, tree) = build(&vec![0x5a; 4 * BLOCK]);
    let block = vec![0x5a; BLOCK];
    let mut leaves = Vec::new();
    let mut range = manifest.range(0, 4).expect("a range");
    for index in 0..4 {
        let proof = tree.proof(index).expect("a proof");
        let verified = range.accept(&proof, &block).expect("a good block");
        leaves.push(*verified.leaf_hash());
    }
    for (at, leaf) in leaves.iter().enumerate() {
        assert!(!leaves[..at].contains(leaf), "block {at} repeats a hash");
    }
    // Blocks 0 and 2 stand on the same side of their neighbour.
    let mut range = manifest.range(0, 1).expect("a range");
    let proof_of_2 = tree.proof(2).expect("a proof");
    assert_eq!(
        range.accept(&proof_of_2, &block).err(),
        Some(BlockError::HashMismatch)
    );
}

#[test]
fn an_extra_and_a_duplicate_block_are_range_finished() {
    let frozen = six_blocks();
    let mut range = frozen.open().range(1, 2).expect("a range");
    for index in [1, 2] {
        assert!(
            range
                .accept(&frozen.proofs[index], frozen.block(index))
                .is_ok()
        );
    }
    for index in [3, 2, 3] {
        let hashed = hashed_bytes(|| {
            assert_eq!(
                range
                    .accept(&frozen.proofs[index], frozen.block(index))
                    .err(),
                Some(BlockError::RangeFinished),
                "block {index}"
            );
        });
        assert_eq!(hashed, 0);
    }
}

#[test]
fn a_good_block_after_a_refusal_is_range_refused() {
    let frozen = six_blocks();
    let good = (&frozen.proofs[0][..], frozen.block(0));
    let refusals = [
        ((&good.0[..64], good.1), BlockError::ProofLength),
        ((good.0, &good.1[1..]), BlockError::BlockLength),
        ((good.0, frozen.block(1)), BlockError::HashMismatch),
    ];
    for ((proof, block), refusal) in refusals {
        let mut range = frozen.open().range(0, 2).expect("a range");
        assert_eq!(range.accept(proof, block).err(), Some(refusal));
        let hashed = hashed_bytes(|| {
            for _ in 0..2 {
                assert_eq!(
                    range.accept(good.0, good.1).err(),
                    Some(BlockError::RangeRefused),
                    "after {refusal:?}"
                );
            }
        });
        assert_eq!(hashed, 0);
    }
}

#[test]
fn a_block_one_byte_long_or_short_is_refused_before_hashing() {
    let frozen = six_blocks();
    let manifest = frozen.open();
    for index in [0, 2, 5] {
        let good = frozen.block(index);
        let long = [good, &[0]].concat();
        for block in [&long[..], &good[1..], &[]] {
            let mut range = manifest.range(index as u64, 1).expect("a range");
            let hashed = hashed_bytes(|| {
                assert_eq!(
                    range.accept(&frozen.proofs[index], block).err(),
                    Some(BlockError::BlockLength),
                    "{} bytes for block {index}",
                    block.len()
                );
            });
            assert_eq!(hashed, 0);
        }
    }
}

#[test]
fn a_proof_of_the_wrong_length_is_refused_before_hashing() {
    let frozen = six_blocks();
    let manifest = frozen.open();
    // Block 0 has three hashes, the last block has two.
    for index in [0, 5] {
        let good = &frozen.proofs[index];
        let one_more = [&good[..], &[0; 32]].concat();
        for proof in [&one_more[..], &good[32..], &good[1..], &good[..31], &[]] {
            let mut range = manifest.range(index as u64, 1).expect("a range");
            let hashed = hashed_bytes(|| {
                assert_eq!(
                    range.accept(proof, frozen.block(index)).err(),
                    Some(BlockError::ProofLength),
                    "{} bytes for block {index}",
                    proof.len()
                );
            });
            assert_eq!(hashed, 0);
        }
    }
}

#[test]
fn a_bad_block_is_refused_at_its_arrival() {
    let frozen = frozen_objects().remove(5);
    let mut range = frozen.open().range(0, 4).expect("a range");
    for index in [0, 1] {
        let verified = range
            .accept(&frozen.proofs[index], frozen.block(index))
            .expect("handed out before the bad block came");
        assert_eq!(verified.bytes(), frozen.block(index));
    }
    let mut bad = frozen.block(2).to_vec();
    bad[100_000] ^= 0x80;
    assert_eq!(
        range.accept(&frozen.proofs[2], &bad).err(),
        Some(BlockError::HashMismatch)
    );
    assert_eq!(
        range.accept(&frozen.proofs[3], frozen.block(3)).err(),
        Some(BlockError::RangeRefused)
    );
}

#[test]
fn a_manifest_is_opened_in_the_documented_order() {
    let good = six_blocks().manifest;
    let changed = |offset: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[offset] = byte;
        bytes
    };
    // The bytes a storing node changed are named by the root and by nothing after it.
    for bytes in [changed(0, 0), changed(1, 15), vec![0; 64], vec![1]] {
        assert_eq!(
            VerifiedManifest::open(&root_over(&good), &bytes).err(),
            Some(ManifestError::RootMismatch)
        );
    }
    // Under a root that names exactly these bytes, the first failing check answers.
    let mut empty_object = good.clone();
    empty_object[2..10].fill(0);
    for (bytes, refusal) in [
        (changed(0, 0), ManifestError::UnsupportedVersion(0)),
        (changed(0, 2), ManifestError::UnsupportedVersion(2)),
        (vec![2; 64], ManifestError::UnsupportedVersion(2)),
        ([&good[..], &[0]].concat(), ManifestError::Length(43)),
        (good[..41].to_vec(), ManifestError::Length(41)),
        (changed(1, 21), ManifestError::BlockSize(21)),
        (empty_object, ManifestError::EmptyObject),
    ] {
        assert_eq!(
            VerifiedManifest::open(&root_over(&bytes), &bytes).err(),
            Some(refusal)
        );
    }
}

#[test]
fn empty_and_65_byte_manifests_are_refused_before_hashing() {
    for len in [0, 65, 1_000] {
        let bytes = vec![1; len];
        let root = root_over(&bytes);
        let hashed = hashed_bytes(|| {
            assert_eq!(
                VerifiedManifest::open(&root, &bytes).err(),
                Some(ManifestError::ReadSize(len))
            );
        });
        assert_eq!(hashed, 0);
    }
    let frozen = six_blocks();
    let hashed = hashed_bytes(|| {
        frozen.open();
    });
    assert_eq!(hashed, 25 + 42);
}

#[test]
fn a_descriptor_length_one_off_is_refused() {
    let frozen = six_blocks();
    let open = |object_len| {
        VerifiedManifest::open_described(&frozen.root, object_len, &frozen.manifest).err()
    };
    assert_eq!(open(327_697), None);
    assert_eq!(open(327_696), Some(ManifestError::DescribedLength));
    assert_eq!(open(327_698), Some(ManifestError::DescribedLength));
    // The checks of the manifest come first.
    assert_eq!(
        VerifiedManifest::open_described(&frozen.root, 1, &frozen.manifest[1..]).err(),
        Some(ManifestError::RootMismatch)
    );
}

#[test]
fn a_range_stays_inside_the_object() {
    let manifest = six_blocks().open();
    let range = |first, count| manifest.range(first, count).err();
    assert_eq!(range(0, 6), None);
    assert_eq!(range(5, 1), None);
    assert_eq!(range(0, 0), Some(RangeError::EmptyRange));
    assert_eq!(range(6, 0), Some(RangeError::EmptyRange));
    assert_eq!(range(6, 1), Some(RangeError::OutOfRange));
    assert_eq!(range(5, 2), Some(RangeError::OutOfRange));
    assert_eq!(range(0, 7), Some(RangeError::OutOfRange));
    assert_eq!(range(u64::MAX, 1), Some(RangeError::OutOfRange));
    assert_eq!(range(1, u64::MAX), Some(RangeError::OutOfRange));
}

#[test]
fn a_refusal_in_one_of_two_interleaved_ranges_leaves_the_other_live() {
    let frozen = six_blocks();
    let manifest = frozen.open();
    let mut first_source = manifest.range(0, 3).expect("a range");
    let mut second_source = manifest.clone().range(3, 3).expect("a range");
    let proof = |index: usize| &frozen.proofs[index][..];

    assert!(first_source.accept(proof(0), frozen.block(0)).is_ok());
    assert!(second_source.accept(proof(3), frozen.block(3)).is_ok());
    assert_eq!(
        first_source.accept(proof(1), frozen.block(2)).err(),
        Some(BlockError::HashMismatch)
    );
    assert!(second_source.accept(proof(4), frozen.block(4)).is_ok());
    assert_eq!(
        first_source.accept(proof(1), frozen.block(1)).err(),
        Some(BlockError::RangeRefused)
    );
    let last = second_source
        .accept(proof(5), frozen.block(5))
        .expect("the last block");
    assert_eq!(last.index(), 5);
}

#[test]
fn a_reopened_manifest_starts_at_block_3() {
    let frozen = six_blocks();
    let kept = frozen.open().manifest().encode();
    let reopened = VerifiedManifest::open(&frozen.root, &kept).expect("the kept manifest");
    let mut range = reopened.range(3, 1).expect("a range");
    let verified = range
        .accept(&frozen.proofs[3], frozen.block(3))
        .expect("block 3");
    assert_eq!(verified.index(), 3);
}
