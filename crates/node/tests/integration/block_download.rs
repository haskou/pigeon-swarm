// SPDX-License-Identifier: AGPL-3.0-only
//! A download from several nodes with the real block tree (ADR 0009 sections 2.1
//! and 2.9): the maker and the verifier of `pigeon-crypto`, and both ends of the
//! block protocol of `pigeon-net` over streams in memory.

mod forwarded;
pub(crate) mod holder;
mod pipe;
mod through_a_node;

use std::{iter, sync::Arc};

use holder::{Change, Checked, Holder, Holding, Kept};
use libp2p::identity::Keypair;
use pigeon_crypto::object_blocks::{VerifiedManifest, build::BlockTree};
use pigeon_net::blocks::{
    AnswerTimeouts, BlockSource as _, DownloadError, DownloadLimits, ask_manifest, download,
};
use pigeon_proto::object_manifest::{BlockSize, ManifestError, OBJECT_HASH_BYTES};

/// 40 blocks of 64 KiB and one byte.
const OBJECT_BYTES: usize = 40 * 65_536 + 1;
const BLOCKS: u64 = 41;

/// Bytes that are different in every block of the object.
fn object() -> Vec<u8> {
    (0..=250_u8).cycle().take(OBJECT_BYTES).collect()
}

fn holder() -> Holder {
    Holder::of(&object(), BlockSize::MIN)
}

/// Sources to these nodes, each with a peer of its own.
fn nodes(holders: impl IntoIterator<Item = Holder>) -> Vec<Holding> {
    let peers = (1..=u8::MAX).map(|name| {
        let key = Keypair::ed25519_from_bytes([name; 32]).expect("a key");
        key.public().to_peer_id()
    });
    let nodes = holders.into_iter().zip(peers);
    nodes
        .map(|(holder, peer)| Holding::new(Arc::new(holder), peer))
        .collect()
}

/// Downloads the whole object, whose checked manifest `manifest` is.
async fn fetch(
    manifest: &VerifiedManifest,
    nodes: &[Holding],
) -> (Result<(), DownloadError<std::convert::Infallible>>, Kept) {
    let mut kept = Kept::default();
    let whole = Vec::from_iter(iter::once(0..manifest.manifest().block_count()));
    let ended = download(
        manifest.object_root(),
        &Checked(manifest.clone()),
        &whole,
        nodes,
        &mut kept,
        &DownloadLimits::default(),
    )
    .await;
    (ended, kept)
}

#[tokio::test(start_paused = true)]
async fn a_download_from_three_replicas_is_byte_equal() {
    let nodes = nodes([holder(), holder(), holder()]);
    let (ended, kept) = fetch(holder().manifest(), &nodes).await;
    assert_eq!(ended, Ok(()));
    assert!(kept.object() == object(), "another object");
    for node in &nodes {
        assert!(node.holder().served() > 0, "a node that served nothing");
    }
}

#[tokio::test(start_paused = true)]
async fn each_block_alone_carries_its_index_and_the_last_flag() {
    let source = holder();
    let nodes = nodes([holder(), holder(), holder()]);
    let (ended, kept) = fetch(source.manifest(), &nodes).await;
    assert_eq!(ended, Ok(()));

    // A consumer takes the blocks in any order. For each it has the index, the
    // flag and the bytes, and it needs no other block to check them.
    let blocks: Vec<_> = kept.blocks().iter().rev().collect();
    assert_eq!(blocks.len() as u64, BLOCKS);
    for (index, block) in blocks {
        let mut alone = source.manifest().range(*index, 1).expect("one block");
        let proof = source.tree().proof(*index).expect("a proof");
        let opened = alone.accept(&proof, &block.bytes).expect("the block");
        assert_eq!(opened.index(), *index);
        assert_eq!(opened.is_last(), block.is_last, "the flag of {index}");
        let is_last = *index == BLOCKS - 1;
        assert_eq!(block.is_last, is_last, "the flag of {index}");
        assert_eq!(block.bytes.len(), if is_last { 1 } else { 65_536 });
    }
}

#[tokio::test(start_paused = true)]
async fn one_changed_byte_in_a_block_a_proof_or_a_manifest_puts_the_replica_out() {
    let manifest = holder().manifest().clone();
    // The changed manifest says that the object has one block.
    for change in [Change::Block(3), Change::Proof(3), Change::Manifest] {
        let nodes = nodes([holder().with(change), holder(), holder()]);
        let (ended, kept) = fetch(&manifest, &nodes).await;
        assert_eq!(ended, Ok(()), "{change:?}");
        assert!(kept.object() == object(), "another object, {change:?}");
        // Out at once: it had one stream, and it got no request after it.
        assert_eq!(nodes[0].holder().requests(), 1, "{change:?}");
        // A stream in memory lets the node start one block ahead of the reader.
        let most = if change == Change::Manifest { 0 } else { 5 };
        assert!(nodes[0].holder().served() <= most, "{change:?}");
    }

    // The changed manifest itself is refused by the object root.
    let [node] = &nodes([holder().with(Change::Manifest)])[..] else {
        unreachable!("one node");
    };
    let mut stream = node.open().await.expect("a stream");
    let root = manifest.object_root();
    let answer = ask_manifest(&mut stream, root, &AnswerTimeouts::default()).await;
    let opened = VerifiedManifest::open(root, &answer.expect("a manifest"));
    assert_eq!(opened.err(), Some(ManifestError::RootMismatch));
}

#[tokio::test(start_paused = true)]
async fn the_kept_leaf_hashes_give_the_block_tree_of_the_object() {
    let source = holder();
    let nodes = nodes([holder(), holder()]);
    let (ended, kept) = fetch(source.manifest(), &nodes).await;
    assert_eq!(ended, Ok(()));
    let leaves: Vec<[u8; OBJECT_HASH_BYTES]> = kept
        .blocks()
        .values()
        .map(|block| block.leaf_hash)
        .collect();
    let tree = BlockTree::from_leaves(source.manifest(), leaves).expect("the tree");
    for index in 0..BLOCKS {
        assert_eq!(tree.proof(index), source.tree().proof(index), "{index}");
    }
}
