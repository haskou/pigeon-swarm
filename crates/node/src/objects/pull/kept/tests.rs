// SPDX-License-Identifier: AGPL-3.0-only
//! Which blocks count as missing, over more than one step of the look.

use std::fs;

use pigeon_platform::{data_dir::private_tempdir, key_files::NodeInstanceName};
use pigeon_proto::object_manifest::BlockSize;

use super::*;
use crate::objects::{
    ImportOrder, ObjectStore, StoreCap,
    test_support::{BLOCK, object_file, pattern},
};

/// Two steps of 64 blocks and a short one.
const BLOCKS: usize = 130;

#[test]
fn one_step_reads_4_mib() {
    for (log2, blocks) in [(16, 64), (18, 16), (20, 4)] {
        let block_size = BlockSize::from_log2(log2).unwrap();
        assert_eq!(blocks_of_a_step(block_size), blocks, "2^{log2}");
    }
}

#[tokio::test]
async fn a_damaged_block_or_proof_is_missing_and_its_neighbours_are_kept() {
    let place = private_tempdir().unwrap();
    let network = NodeInstanceName::public();
    let store = ObjectStore::open(place.path()).unwrap();
    let object = pattern(BLOCKS * BLOCK - 1);
    let order = ImportOrder {
        network: &network,
        cap: StoreCap::new(1 << 30).unwrap(),
        block_size: BlockSize::MIN,
    };
    let held = store.import_from(&order, &mut &object[..], object.len() as u64);
    let root = held.unwrap().root;
    let bytes = store.rows.manifest(&network, &root).unwrap().unwrap();
    let manifest = VerifiedManifest::open(&root, &bytes).unwrap();
    let open = || PartialFiles::open(place.path(), &network, &root, manifest.manifest()).unwrap();
    let whole = missing_blocks(&Arc::new(open()), &manifest).await;
    assert_eq!(whole.unwrap(), []);

    // 130 blocks have slots of eight hashes.
    let slot = 8 * 32;
    for (kind, len, damaged) in [
        ("blocks", BLOCK, [0, 63, 64, 100, 129]),
        ("proofs", slot, [1, 65, 66, 127, 128]),
    ] {
        let path = object_file(place.path(), &network, &root, kind);
        let mut bytes = fs::read(&path).unwrap();
        for index in damaged {
            bytes[index * len] ^= 1;
        }
        fs::write(&path, bytes).unwrap();
    }
    // The slot of a block whose proof was not written yet.
    let path = object_file(place.path(), &network, &root, "proofs");
    let mut bytes = fs::read(&path).unwrap();
    bytes[80 * slot..81 * slot].fill(0);
    fs::write(&path, bytes).unwrap();

    let missing = missing_blocks(&Arc::new(open()), &manifest).await;

    assert_eq!(missing.unwrap(), [0..2, 63..67, 80..81, 100..101, 127..130]);
}
