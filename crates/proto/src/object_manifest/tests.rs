// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the object manifest and of the block arithmetic (ADR 0009 section
//! 2.1). The frozen manifests are values of
//! `crates/crypto/tests/vectors/object_manifest_oracle.py`, which uses no
//! library.

use super::*;

/// 64 KiB, the smallest block size.
const MIN_BLOCK: u64 = 65_536;

/// Block size, object length and encoded manifest of each frozen object.
const FROZEN: [(u8, u64, &str); 6] = [
    (
        16,
        1,
        "011000000000000000012d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    ),
    (
        16,
        65_536,
        "0110000000000001000068d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
    ),
    (
        16,
        65_537,
        "011000000000000100017c99f9840a73dfcb6e5bfe4ff6d1558acab7e015640790c26411818bdbe17eca",
    ),
    (
        16,
        102_400,
        "01100000000000019000bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
    ),
    (
        16,
        327_697,
        "01100000000000050011cd1d6477c2eed2404c5c2f63da2f5f01582edefcfd082dc150f15f137fdba573",
    ),
    (
        18,
        786_433,
        "011200000000000c00015599c118148036c9342db6d8be1d586d21948df6ace7479efb33c6ff37c47ef5",
    ),
];

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A manifest with a tree root of `0x5a` bytes.
fn manifest(block_size_log2: u8, object_len: u64) -> ObjectManifest {
    ObjectManifest::new(
        BlockSize::from_log2(block_size_log2).expect("block size"),
        NonZeroU64::new(object_len).expect("length"),
        TreeRoot::new([0x5a; OBJECT_HASH_BYTES]),
    )
}

/// The encoding of a valid manifest with `byte` at `offset`.
fn with_byte(offset: usize, byte: u8) -> [u8; OBJECT_MANIFEST_BYTES] {
    let mut bytes = manifest(16, 300_000).encode();
    bytes[offset] = byte;
    bytes
}

#[test]
fn frozen_manifests_encode_and_decode() {
    for (block_size_log2, object_len, encoded) in FROZEN {
        let bytes = from_hex(encoded);
        let read = ObjectManifest::decode(&bytes).expect("a frozen manifest");
        assert_eq!(read.block_size().log2(), block_size_log2);
        assert_eq!(read.object_len(), object_len);
        assert_eq!(read.tree_root().as_bytes()[..], bytes[10..]);
        assert_eq!(read.encode()[..], bytes);
    }
}

#[test]
fn a_manifest_of_41_or_43_bytes_is_refused() {
    let bytes = manifest(16, 300_000).encode();
    assert_eq!(
        ObjectManifest::decode(&bytes[..41]),
        Err(ManifestError::Length(41))
    );
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(
        ObjectManifest::decode(&longer),
        Err(ManifestError::Length(43))
    );
    assert_eq!(ObjectManifest::decode(&bytes), Ok(manifest(16, 300_000)));
}

#[test]
fn an_empty_input_is_no_manifest() {
    assert_eq!(ObjectManifest::decode(&[]), Err(ManifestError::ReadSize(0)));
}

#[test]
fn block_size_log2_15_and_21_are_refused_16_and_20_pass() {
    for refused in [0, 15, 21, 255] {
        assert_eq!(
            ObjectManifest::decode(&with_byte(1, refused)),
            Err(ManifestError::BlockSize(refused))
        );
    }
    for (accepted, bytes) in [(16, MIN_BLOCK), (18, 262_144), (20, 1_048_576)] {
        let read = ObjectManifest::decode(&with_byte(1, accepted)).expect("in the range");
        assert_eq!(read.block_size().log2(), accepted);
        assert_eq!(read.block_size().bytes(), bytes);
    }
}

#[test]
fn an_empty_object_is_refused() {
    let mut bytes = manifest(16, 300_000).encode();
    bytes[2..10].fill(0);
    assert_eq!(
        ObjectManifest::decode(&bytes),
        Err(ManifestError::EmptyObject)
    );
    bytes[9] = 1;
    assert_eq!(ObjectManifest::decode(&bytes), Ok(manifest(16, 1)));
}

#[test]
fn version_0_and_2_are_refused() {
    for version in [0, 2, 255] {
        assert_eq!(
            ObjectManifest::decode(&with_byte(0, version)),
            Err(ManifestError::UnsupportedVersion(version))
        );
        // The version is read before the length, so a longer manifest of a later version is
        // refused as a version.
        assert_eq!(
            ObjectManifest::decode(&[version; 43]),
            Err(ManifestError::UnsupportedVersion(version))
        );
    }
}

#[test]
fn block_count_and_last_length_at_the_edges() {
    // Length, number of blocks, length of the last block.
    for (object_len, block_count, last_len) in [
        (1, 1, 1),
        (MIN_BLOCK - 1, 1, MIN_BLOCK - 1),
        (MIN_BLOCK, 1, MIN_BLOCK),
        (MIN_BLOCK + 1, 2, 1),
        (2 * MIN_BLOCK, 2, MIN_BLOCK),
        (u64::MAX, 1 << 48, MIN_BLOCK - 1),
    ] {
        let manifest = manifest(16, object_len);
        assert_eq!(manifest.block_count(), block_count, "{object_len}");
        assert_eq!(
            manifest.block_len(block_count - 1),
            last_len,
            "{object_len}"
        );
        assert_eq!(manifest.block_len(block_count), 0, "{object_len}");
        if block_count > 1 {
            assert_eq!(manifest.block_len(0), MIN_BLOCK, "{object_len}");
            assert_eq!(
                manifest.block_len(block_count - 2),
                MIN_BLOCK,
                "{object_len}"
            );
        }
    }
}

/// A neighbour as the blocks it covers: first block, number of blocks, on the
/// left or not.
type Cover = (u64, u64, bool);

/// The neighbours of `block` under the node of the blocks `first..first + count`,
/// lowest first, by the definition of the tree: the left part holds the largest
/// power of two that is smaller than `count` (BLAKE3 paper, section 2.1).
fn neighbours(first: u64, count: u64, block: u64) -> Vec<Cover> {
    if count == 1 {
        return Vec::new();
    }
    let left = count.div_ceil(2).next_power_of_two();
    let (mut below, neighbour) = if block < first + left {
        (
            neighbours(first, left, block),
            (first + left, count - left, false),
        )
    } else {
        (
            neighbours(first + left, count - left, block),
            (first, left, true),
        )
    };
    below.push(neighbour);
    below
}

#[test]
fn siblings_of_every_index_for_1_to_70_blocks() {
    for block_count in 1..=70 {
        for index in 0..block_count {
            let walk: Vec<Sibling> = Siblings::new(index, block_count - 1).collect();
            let covers: Vec<Cover> = walk
                .iter()
                .map(|sibling| {
                    let first = sibling.index << sibling.level;
                    let width = (block_count - first).min(1 << sibling.level);
                    (first, width, sibling.is_left())
                })
                .collect();
            assert_eq!(
                covers,
                neighbours(0, block_count, index),
                "block {index} of {block_count}"
            );
            let roots: Vec<bool> = walk.iter().map(|sibling| sibling.joins_root).collect();
            let mut expected = vec![false; walk.len()];
            if let Some(last) = expected.last_mut() {
                *last = true;
            }
            assert_eq!(roots, expected, "block {index} of {block_count}");
        }
        assert_eq!(
            Siblings::new(block_count, block_count - 1).count(),
            0,
            "no block {block_count}"
        );
    }
}

#[test]
fn a_proof_never_exceeds_48_hashes_and_is_19_for_100_gib() {
    let largest = manifest(16, u64::MAX);
    assert_eq!(largest.siblings(0).count(), MAX_PROOF_HASHES);
    assert_eq!(largest.proof_len(0), 1_536);
    assert_eq!(
        largest.proof_len(largest.block_count() - 1),
        MAX_PROOF_BYTES
    );
    assert_eq!(largest.proof_len(largest.block_count()), 0);

    let hundred_gib = manifest(18, 100 << 30);
    assert_eq!(hundred_gib.block_count(), 409_600);
    assert_eq!(hundred_gib.proof_len(0), 19 * 32);
    assert_eq!(manifest(16, 1).proof_len(0), 0);
}

#[test]
fn object_root_debug_shows_four_bytes() {
    let mut bytes = [0xee; OBJECT_HASH_BYTES];
    bytes[..4].copy_from_slice(&[0x01, 0xab, 0x00, 0xff]);
    assert_eq!(
        format!("{:?}", ObjectRoot::new(bytes)),
        "ObjectRoot(01ab00ff..)"
    );
    assert_eq!(
        format!("{:?}", TreeRoot::new(bytes)),
        "TreeRoot(01ab00ff..)"
    );
}
