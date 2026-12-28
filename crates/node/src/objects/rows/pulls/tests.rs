// SPDX-License-Identifier: AGPL-3.0-only
//! The row of a pull beside new orders, removals and imports of the same object.

use std::path::PathBuf;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::object_manifest::BlockSize;

use super::*;
use crate::objects::{
    ImportOrder, ObjectStore, stored_bytes,
    test_support::{BLOCK, object_files, pattern},
};

const CAP: StoreCap = StoreCap::new(StoreCap::MIN_BYTES).unwrap();
const PEER: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

fn store() -> (tempfile::TempDir, ObjectStore) {
    let place = private_tempdir().unwrap();
    let store = ObjectStore::open(place.path()).unwrap();
    (place, store)
}

/// An order of the object `root` from one node at the port `port`.
fn order(root: ObjectRoot, port: u16) -> PullOrder {
    let address = format!("/ip4/203.0.114.7/tcp/{port}/p2p/{PEER}");
    PullOrder {
        network: NodeInstanceName::public(),
        root,
        peers: PullPeers::new(vec![parse_peer_addr(&address).unwrap()]).unwrap(),
    }
}

fn root(name: u8) -> ObjectRoot {
    ObjectRoot::new([name; 32])
}

fn state(store: &ObjectStore, root: &ObjectRoot) -> Option<PullState> {
    store.pull_state(&NodeInstanceName::public(), root).unwrap()
}

/// The manifest and the bytes of an object of five blocks.
fn built() -> (Vec<u8>, VerifiedManifest, u64) {
    let object = pattern(5 * BLOCK);
    let mut builder = pigeon_crypto::object_blocks::build::ObjectBuilder::new(BlockSize::MIN);
    for block in object.chunks(BLOCK) {
        builder.push(block).unwrap();
    }
    let (manifest, _) = builder.finish().unwrap();
    let needed = stored_bytes(object.len() as u64, BlockSize::MIN).unwrap();
    (object, manifest, needed)
}

/// The turn of `order`, whose object of `needed` bytes is on its way.
fn begun(store: &ObjectStore, order: &PullOrder, manifest: &VerifiedManifest, needed: u64) -> i64 {
    store.order_pull(order).unwrap();
    let turn = store.rows.claim(order).unwrap().unwrap().turn;
    let reserved = store
        .rows
        .reserve_pull(turn, manifest, needed, CAP, || Ok(()));
    assert_eq!(reserved.unwrap(), Reserved::Fits(()));
    turn
}

#[test]
fn an_order_that_waits_takes_the_new_addresses_at_its_place() {
    let (_place, store) = store();
    let (first, again) = (order(root(1), 4001), order(root(1), 4002));
    store.order_pull(&first).unwrap();
    store.order_pull(&order(root(2), 4001)).unwrap();

    store.order_pull(&again).unwrap();

    assert_eq!(store.next_pull().unwrap(), Some(again.clone()));
    // Whoever read the row before works on what the owner no longer wants.
    assert!(store.rows.claim(&first).unwrap().is_none());
    assert!(store.rows.claim(&again).unwrap().is_some());
}

#[test]
fn a_new_order_changes_nothing_for_a_pull_that_runs() {
    let (_place, store) = store();
    let (_, manifest, needed) = built();
    let running = order(*manifest.object_root(), 4001);
    begun(&store, &running, &manifest, needed);

    store
        .order_pull(&order(*manifest.object_root(), 4002))
        .unwrap();

    assert_eq!(store.next_pull().unwrap(), Some(running));
    assert_eq!(store.used_bytes().unwrap(), needed);
}

#[test]
fn a_failure_is_read_back_as_it_was_written_and_a_new_order_goes_behind_the_others() {
    let (_place, store) = store();
    let failures = [
        PullFailure::Unavailable(ObjectUnavailable {
            object: root(1),
            holders_asked: 7,
        }),
        PullFailure::OverCap {
            needed: u64::MAX,
            free: 12,
        },
        PullFailure::TooLong,
        PullFailure::Disk,
    ];
    for failure in failures {
        let first = order(root(1), 4001);
        store.order_pull(&first).unwrap();
        let turn = store.rows.claim(&first).unwrap().unwrap().turn;

        assert!(store.rows.fail_pull(turn, &failure).unwrap());

        assert_eq!(state(&store, &root(1)), Some(PullState::Failed(failure)));
        assert_eq!(store.next_pull().unwrap(), None);
        let second = order(root(2), 4001);
        store.order_pull(&second).unwrap();
        store.order_pull(&first).unwrap();
        assert_eq!(state(&store, &root(1)), Some(PullState::Ordered));
        assert_eq!(store.next_pull().unwrap(), Some(second));
        for name in [1, 2] {
            let network = NodeInstanceName::public();
            assert!(store.remove(&network, &root(name)).unwrap());
        }
    }
}

/// The owner removed the first order and gave the same one again.
#[test]
fn a_pull_changes_no_row_of_a_later_order() {
    let (_place, store) = store();
    let (_, manifest, needed) = built();
    let object = *manifest.object_root();
    let wanted = order(object, 4001);
    let old = begun(&store, &wanted, &manifest, needed);
    assert!(store.remove(&wanted.network, &object).unwrap());
    store.order_pull(&wanted).unwrap();

    let rows = &store.rows;
    assert!(!rows.has_turn(old).unwrap());
    assert!(!rows.hold_pull(old).unwrap());
    assert!(!rows.fail_pull(old, &PullFailure::Disk).unwrap());
    let no_files = || panic!("the files of the later order");
    let failed = rows.fail_empty_pull(old, &PullFailure::Disk, no_files);
    assert!(!failed.unwrap());
    let make = || -> Result<(), _> { panic!("the files of the later order") };
    let reserved = rows.reserve_pull(old, &manifest, needed, CAP, make);
    assert_eq!(reserved.unwrap(), Reserved::Gone);

    assert_eq!(state(&store, &object), Some(PullState::Ordered));
    let new = rows.claim(&wanted).unwrap().unwrap();
    assert!(new.turn > old);
    assert!(rows.has_turn(new.turn).unwrap());
}

/// A stop between the two would leave files that no row names, or a row whose bytes are free.
#[test]
fn the_row_changes_only_when_its_files_do() {
    let (_place, store) = store();
    let (_, manifest, needed) = built();
    let wanted = order(*manifest.object_root(), 4001);
    store.order_pull(&wanted).unwrap();
    let turn = store.rows.claim(&wanted).unwrap().unwrap().turn;
    let refused = || {
        Err(ObjectStoreError::File {
            path: PathBuf::from("objects"),
            reason: std::io::ErrorKind::StorageFull.into(),
        })
    };

    let reserved = store
        .rows
        .reserve_pull::<()>(turn, &manifest, needed, CAP, refused);

    assert!(reserved.is_err());
    assert_eq!(store.used_bytes().unwrap(), 0);
    assert_eq!(state(&store, &wanted.root), Some(PullState::Ordered));

    let fits = store
        .rows
        .reserve_pull(turn, &manifest, needed, CAP, || Ok(()));
    assert_eq!(fits.unwrap(), Reserved::Fits(()));
    let ended = store
        .rows
        .fail_empty_pull(turn, &PullFailure::Disk, refused);
    assert!(ended.is_err());
    assert_eq!(store.used_bytes().unwrap(), needed);
    assert_eq!(state(&store, &wanted.root), Some(PullState::Pulling));
}

/// The object is whole then, so nobody has to fetch it any more.
#[test]
fn an_import_of_an_ordered_object_takes_the_place_of_its_pull() {
    let (object, manifest, needed) = built();
    let network = NodeInstanceName::public();
    let import = ImportOrder {
        network: &network,
        cap: CAP,
        block_size: BlockSize::MIN,
    };
    for is_running in [false, true] {
        let (place, store) = store();
        let wanted = order(*manifest.object_root(), 4001);
        if is_running {
            begun(&store, &wanted, &manifest, needed);
        } else {
            store.order_pull(&wanted).unwrap();
        }
        let turn = store.rows.claim(&wanted).unwrap().unwrap().turn;

        let held = store.import_from(&import, &mut &object[..], object.len() as u64);

        let held = held.unwrap();
        assert_eq!(store.list(&network).unwrap(), [held]);
        assert_eq!(store.used_bytes().unwrap(), needed);
        assert_eq!(object_files(place.path()).len(), 2);
        assert!(!store.rows.has_turn(turn).unwrap(), "the pull goes on");
        assert_eq!(store.next_pull().unwrap(), None);
        let object_len = object.len() as u64;
        let is_held = Some(PullState::Held { object_len });
        assert_eq!(state(&store, &wanted.root), is_held);
        // Neither an order nor another import takes a held object away.
        store.order_pull(&wanted).unwrap();
        let again = store.import_from(&import, &mut &object[..], object_len);
        assert_eq!(again.unwrap(), held);
        assert_eq!(store.list(&network).unwrap(), [held]);
    }
}
