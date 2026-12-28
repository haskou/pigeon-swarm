// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests of the objects share: the frozen objects, whose roots and proofs an oracle
//! outside this workspace computed, the places of the files, and a server that was busy once.

use std::{
    fs,
    path::{Path, PathBuf},
};

use libp2p::PeerId;
use pigeon_crypto::hex;
use pigeon_net::blocks::{BlockProvider as _, Refusal};
use pigeon_platform::{data_dir::private_tempdir, key_files::NodeInstanceName};
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{BlockSize, ObjectRoot},
};

use super::{
    ImportOrder, ListedPeers, OBJECTS_FOLDER, ObjectServing, ObjectStore, ServeLimits,
    ServeSettings, StoreCap, budget::Requester, serve::ObjectServer,
};
use crate::connection_gate::native_source;

const FROZEN: &str = include_str!("../../../crypto/tests/vectors/object_manifest_v1.txt");

/// 64 KiB, the smallest block size.
pub(crate) const BLOCK: usize = 65_536;

/// An object of the frozen file, with its input built again.
pub(crate) struct FrozenObject {
    /// The size of its blocks in KiB.
    pub(crate) block_kib: u64,
    /// Its bytes.
    pub(crate) object: Vec<u8>,
    /// Its root.
    pub(crate) root: ObjectRoot,
    /// The proof of each block.
    pub(crate) proofs: Vec<Vec<u8>>,
}

/// Byte `i` is `i mod 251`, as in every frozen object.
pub(crate) fn pattern(len: usize) -> Vec<u8> {
    (0..=250).cycle().take(len).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// Every object of the frozen file.
pub(crate) fn frozen_objects() -> Vec<FrozenObject> {
    let mut objects: Vec<FrozenObject> = Vec::new();
    for line in FROZEN.lines().filter(|line| !line.starts_with('#')) {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["object", log2, len, _, root] => objects.push(FrozenObject {
                block_kib: 1 << (log2.parse::<u32>().unwrap() - 10),
                object: pattern(len.parse().unwrap()),
                root: ObjectRoot::new(from_hex(root).try_into().unwrap()),
                proofs: Vec::new(),
            }),
            ["proof", _, hashes] => objects
                .last_mut()
                .unwrap()
                .proofs
                .push(from_hex(hashes.trim_start_matches('-'))),
            _ => panic!("unknown row {line}"),
        }
    }
    assert_eq!(objects.len(), 6);
    objects
}

/// The file of the object `root` of `network` in `data_dir` that ends in `.<kind>`.
pub(crate) fn object_file(
    data_dir: &Path,
    network: &NodeInstanceName,
    root: &ObjectRoot,
    kind: &str,
) -> PathBuf {
    data_dir
        .join(OBJECTS_FOLDER)
        .join(network.as_str())
        .join(format!("{}.{kind}", hex::encode(root.as_bytes())))
}

/// Every entry below `folder`, with its path from there; none when it does not exist.
pub(crate) fn entries_below(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_owned()];
    while let Some(next) = folders.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.map(Result::unwrap) {
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.path());
            }
            found.push(entry.path().strip_prefix(folder).unwrap().to_owned());
        }
    }
    found.sort();
    found
}

/// Every file of an object in `data_dir`, finished or not. Folders do not count.
pub(crate) fn object_files(data_dir: &Path) -> Vec<PathBuf> {
    let folder = data_dir.join(OBJECTS_FOLDER);
    let mut files = entries_below(&folder);
    files.retain(|path| !folder.join(path).is_dir());
    files
}

/// A server that refused one request over a limit since its start: the second answer in progress
/// of one peer.
pub(crate) async fn server_with_a_refusal() -> ObjectServer {
    let place = private_tempdir().unwrap();
    let network = NodeInstanceName::public();
    let order = ImportOrder {
        network: &network,
        cap: StoreCap::new(StoreCap::MIN_BYTES).unwrap(),
        block_size: BlockSize::MIN,
    };
    let store = ObjectStore::open(place.path()).unwrap();
    let held = store.import_from(&order, &mut &[7_u8][..], 1).unwrap();
    let limits = ServeLimits::new(ServeSettings {
        answers_per_peer: 1,
        ..ServeSettings::default()
    });
    let objects = ObjectServing::open(place.path(), limits.unwrap()).unwrap();
    let server = objects.server(network, ListedPeers::Private([].into()));
    let requester = Requester::Direct {
        peer: PeerId::random(),
        source: native_source(0x2a00, 1, 1, 1),
    };
    let provider = server.provider(requester, None);
    let request = BlockRequest::Manifest(held.root);
    let first = provider.admit(&request).await;
    assert!(first.is_ok(), "the first answer");
    assert_eq!(provider.admit(&request).await.err(), Some(Refusal::Busy));
    server
}
