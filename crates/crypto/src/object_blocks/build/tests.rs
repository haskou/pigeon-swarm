// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the maker of manifests, trees and proofs (ADR 0009 section 2.1),
//! with real BLAKE3. The frozen values come from `object_manifest_oracle.py`,
//! which uses no library.

use super::*;
use crate::object_blocks::tests::{BLOCK, pattern};
use crate::{hex, work_count};

const FROZEN: &str = include_str!("../../../tests/vectors/object_manifest_v1.txt");

fn build(block_size: BlockSize, object: &[u8]) -> (VerifiedManifest, BlockTree) {
    let mut builder = ObjectBuilder::new(block_size);
    let block_len = usize::try_from(block_size.bytes()).expect("fits");
    for block in object.chunks(block_len) {
        builder.push(block).expect("a block");
    }
    builder.finish().expect("an object")
}

/// The leaf hashes a reader keeps of `object`, which has blocks of 64 KiB, from
/// a range that accepted every block with the proof of `tree`.
fn verified_leaves(manifest: &VerifiedManifest, tree: &BlockTree, object: &[u8]) -> Vec<TreeHash> {
    let block_count = manifest.manifest().block_count();
    let mut range = manifest.range(0, block_count).expect("the whole object");
    (0..)
        .zip(object.chunks(BLOCK))
        .map(|(index, block)| {
            let proof = tree.proof(index).expect("a proof");
            let verified = range.accept(&proof, block).expect("a good block");
            *verified.leaf_hash()
        })
        .collect()
}

#[test]
fn the_maker_gives_the_frozen_manifests_roots_and_proofs() {
    let mut made = Vec::new();
    for row in FROZEN.lines().filter(|line| line.starts_with("object ")) {
        let fields: Vec<&str> = row.split(' ').collect();
        let block_size = BlockSize::from_log2(fields[1].parse().expect("log2")).expect("size");
        let object = pattern(fields[2].parse().expect("length"));
        let (manifest, tree) = build(block_size, &object);
        made.push(format!(
            "object {} {} {} {}",
            fields[1],
            fields[2],
            hex::encode(&manifest.manifest().encode()),
            hex::encode(manifest.object_root().as_bytes())
        ));
        let block_count = manifest.manifest().block_count();
        for index in 0..block_count {
            let proof = hex::encode(&tree.proof(index).expect("a proof"));
            let proof = if proof.is_empty() { "-" } else { &proof };
            made.push(format!("proof {index} {proof}"));
        }
        assert_eq!(tree.proof(block_count), None);
    }
    let frozen: Vec<&str> = FROZEN
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(made, frozen);
}

#[test]
fn an_object_of_1_to_70_blocks_goes_from_the_maker_to_the_verifier() {
    let object = pattern(69 * BLOCK + 1);
    for block_count in 1..=70 {
        // The last block has one byte.
        let object = &object[..=(block_count - 1) * BLOCK];
        let (manifest, tree) = build(BlockSize::MIN, object);
        assert_eq!(manifest.manifest().block_count(), block_count as u64);
        assert_eq!(
            *manifest.manifest().tree_root().as_bytes(),
            *blake3::hash(object).as_bytes(),
            "{block_count} blocks"
        );

        let leaves = verified_leaves(&manifest, &tree, object);
        let kept = BlockTree::from_leaves(&manifest, leaves).expect("the kept leaves");
        for index in 0..block_count as u64 {
            assert_eq!(kept.proof(index), tree.proof(index), "block {index}");
        }
    }
}

#[test]
fn one_changed_leaf_is_refused() {
    let object = pattern(5 * BLOCK);
    let (manifest, tree) = build(BlockSize::MIN, &object);
    let leaves = verified_leaves(&manifest, &tree, &object);
    for changed in 0..leaves.len() {
        let mut leaves = leaves.clone();
        leaves[changed][31] ^= 1;
        assert_eq!(
            BlockTree::from_leaves(&manifest, leaves).err(),
            Some(LeavesError::RootMismatch),
            "leaf {changed}"
        );
    }
}

#[test]
fn a_wrong_number_of_leaves_is_refused_before_hashing() {
    let object = pattern(5 * BLOCK);
    let (manifest, tree) = build(BlockSize::MIN, &object);
    let leaves = verified_leaves(&manifest, &tree, &object);
    let one_more = [&leaves[..], &leaves[4..]].concat();
    for leaves in [Vec::new(), leaves[..4].to_vec(), one_more] {
        work_count::reset();
        assert_eq!(
            BlockTree::from_leaves(&manifest, leaves).err(),
            Some(LeavesError::Count)
        );
        assert_eq!(work_count::take().hashed_bytes, 0);
    }
}

#[test]
fn an_object_with_no_block_is_refused() {
    let builder = ObjectBuilder::new(BlockSize::DEFAULT);
    assert_eq!(builder.finish().err(), Some(BuildError::NoBlocks));
}

#[test]
fn a_refused_block_is_not_hashed_and_changes_nothing() {
    let object = pattern(2 * BLOCK);
    let mut builder = ObjectBuilder::new(BlockSize::MIN);
    for block in object.chunks(BLOCK) {
        work_count::reset();
        assert_eq!(builder.push(&[]), Err(BuildError::EmptyBlock));
        assert_eq!(
            builder.push(&object[..=BLOCK]),
            Err(BuildError::BlockTooLong)
        );
        assert_eq!(work_count::take().hashed_bytes, 0);
        assert_eq!(builder.push(block), Ok(()));
    }
    let (manifest, _) = builder.finish().expect("an object");
    let (expected, _) = build(BlockSize::MIN, &object);
    assert_eq!(manifest.object_root(), expected.object_root());
}

#[test]
fn a_block_after_a_short_one_is_refused() {
    for short in [1, BLOCK - 1] {
        let mut builder = ObjectBuilder::new(BlockSize::MIN);
        assert_eq!(builder.push(&vec![7; BLOCK]), Ok(()));
        assert_eq!(builder.push(&vec![7; short]), Ok(()));
        for next in [1, BLOCK] {
            assert_eq!(
                builder.push(&vec![7; next]),
                Err(BuildError::AfterShortBlock),
                "{next} bytes after {short}"
            );
        }
        let (manifest, _) = builder.finish().expect("an object");
        assert_eq!(manifest.manifest().object_len(), (BLOCK + short) as u64);
    }
}

#[test]
fn an_object_length_over_its_field_is_refused() {
    // No test can push this many bytes, so the builder starts one block below the limit.
    let mut builder = ObjectBuilder {
        object_len: u64::MAX - (BLOCK as u64 - 1),
        leaves: vec![[0; OBJECT_HASH_BYTES]],
        ..ObjectBuilder::new(BlockSize::MIN)
    };
    assert_eq!(
        builder.push(&vec![7; BLOCK]),
        Err(BuildError::ObjectTooLong)
    );
    assert_eq!(builder.push(&vec![7; BLOCK - 1]), Ok(()));
    assert_eq!(builder.object_len, u64::MAX);
}
