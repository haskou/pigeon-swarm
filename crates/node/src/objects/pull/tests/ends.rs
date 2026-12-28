// SPDX-License-Identifier: AGPL-3.0-only
//! The ends of a pull without the object: nobody has it, the disk refuses, the owner removes it.

use std::{io, sync::Arc, time::Duration};

use pigeon_proto::{block_protocol::BlockRequest, object_manifest::BlockSize};
use tokio::time::{Instant, sleep, timeout};

use super::{
    disk::{BadDisk, Refused},
    nodes::{Halting, Says, Way},
    support::{Place, held, holder, object, order, paused, public, unavailable},
};
use crate::objects::{
    PullFailure, PullState, files::ObjectPart, stored_bytes, test_support::BLOCK,
};

#[test]
fn an_object_that_nobody_has_is_unavailable_and_counts_who_was_asked() {
    paused(|| async {
        let (wanted, other) = (holder(&object(1, 5)), holder(&object(2, 1)));
        let root = *wanted.manifest().object_root();
        let ways = |names: &[u8]| -> Vec<Way> {
            let way = |name: &u8| Way::to_holder(*name, &other);
            names.iter().map(way).collect()
        };
        // Two connections to one node are one node.
        for (names, asked) in [(&[][..], 0), (&[1], 1), (&[1, 2], 2), (&[1, 1, 2], 2)] {
            let place = Place::new();
            let ended = place.pull(root, &ways(names)).await;
            assert_eq!(ended, Some(unavailable(root, asked)), "{names:?}");
            assert_eq!(place.store.used_bytes().unwrap(), 0, "{names:?}");
            assert_eq!(place.files(), 0, "{names:?}");
        }

        // A node that has the manifest and no block of it.
        let place = Place::new();
        let says = Says::new(root, *wanted.manifest().manifest());
        let ended = place.pull(root, &[Way::to(1, &says)]).await;
        assert_eq!(ended, Some(unavailable(root, 1)));
        let first = says.asked().first().copied();
        assert_eq!(first, Some(BlockRequest::Manifest(root)));
        assert!(says.asked().len() > 1, "no block was asked for");
    });
}

/// The files and their bytes stay for a new order, the object is not served, and the node goes
/// on with other pulls.
#[test]
fn a_full_disk_or_a_failed_write_fails_the_pull_and_the_node_pulls_on() {
    paused(|| async {
        for (refused, kind) in [
            (Refused::Write(0), io::ErrorKind::StorageFull),
            (Refused::Write(3), io::ErrorKind::StorageFull),
            (Refused::Write(3), io::ErrorKind::Other),
            (Refused::Sync, io::ErrorKind::StorageFull),
            (Refused::Sync, io::ErrorKind::Other),
        ] {
            let case = format!("{refused:?}, {kind:?}");
            // More than half of the cap: the new order must not count its bytes twice.
            let (wanted, other) = (object(1, 9), object(2, 2));
            let (node, second) = (holder(&wanted), holder(&other));
            let root = *node.manifest().object_root();
            let place = Place::new();
            let puller = place.puller().writing_to(BadDisk::new(refused, kind));
            let ways = [Way::to_holder(1, &node)];

            let ended = place.pull_with(&puller, root, &ways).await;

            let failed = Some(PullState::Failed(PullFailure::Disk));
            assert_eq!(ended, failed, "{case}");
            assert_eq!(place.store.list(&public()).unwrap(), [], "{case}");
            let counted = stored_bytes(wanted.len() as u64, BlockSize::MIN);
            assert_eq!(place.store.used_bytes().ok(), counted, "{case}");
            assert_eq!(place.files(), 2, "{case}");
            assert_eq!(place.store.next_pull().unwrap(), None, "{case}");

            let other_root = *second.manifest().object_root();
            let others = [Way::to_holder(1, &second)];
            let ended = place.pull(other_root, &others).await;
            assert_eq!(ended, Some(held(&other)), "{case}");
            place.assert_held(&other, &second);

            assert_eq!(place.pull(root, &ways).await, Some(held(&wanted)), "{case}");
            place.assert_held(&wanted, &node);
        }
    });
}

/// A stop between the two writes leaves a block without its proof, and never a proof that
/// stands for a block which is not there.
#[test]
fn each_block_is_written_before_its_proof() {
    paused(|| async {
        let wanted = object(1, 5);
        let node = holder(&wanted);
        let root = *node.manifest().object_root();
        let place = Place::new();
        let disk = BadDisk::new(Refused::Write(usize::MAX), io::ErrorKind::Other);
        let puller = place.puller().writing_to(Arc::clone(&disk) as Arc<_>);

        let ended = place
            .pull_with(&puller, root, &[Way::to_holder(1, &node)])
            .await;

        assert_eq!(ended, Some(held(&wanted)));
        let log = disk.log();
        let slot = node.tree().proof(0).unwrap().len() as u64;
        for index in 0..5 {
            let place_of = |part, at| log.iter().position(|write| *write == (part, at));
            let block = place_of(ObjectPart::Blocks, index * BLOCK as u64);
            let proof = place_of(ObjectPart::Proofs, index * slot);
            assert!(block.is_some() && block < proof, "block {index}: {log:?}");
        }
    });
}

/// The moments are apart by less than any time between two looks that would be too long.
#[test]
fn a_removed_order_stops_within_a_second_and_leaves_no_file_and_no_byte() {
    paused(|| async {
        for moment in [4_010, 4_310, 4_610, 4_910] {
            let wanted = object(1, 5);
            let node = holder(&wanted);
            let root = *node.manifest().object_root();
            let place = Place::new();
            let order = order(root);
            place.store.order_pull(&order).unwrap();
            let puller = place.puller();
            let running = tokio::spawn(async move {
                let ways = [Way::to(1, &Arc::new(Halting(node, 3)))];
                puller.run(&order, &ways).await.unwrap()
            });
            sleep(Duration::from_millis(moment)).await;
            assert_eq!(place.state(&root), Some(PullState::Pulling));
            assert_eq!(place.files(), 2);

            let start = Instant::now();
            assert!(place.store.remove(&public(), &root).unwrap(), "no such row");
            let ended = timeout(Duration::from_secs(10), running).await;

            assert_eq!(ended.map(Result::unwrap), Ok(None));
            let time = start.elapsed();
            assert!(time <= Duration::from_secs(1), "{moment}: after {time:?}");
            assert_eq!(place.state(&root), None);
            assert_eq!(place.files(), 0);
            assert_eq!(place.store.used_bytes().unwrap(), 0);
        }
    });
}

/// The pull that ran must not say that the new order is done: its files are gone.
#[test]
fn an_object_that_is_ordered_again_at_once_after_its_removal_is_pulled_whole() {
    paused(|| async {
        let wanted = object(1, 5);
        let node = holder(&wanted);
        let root = *node.manifest().object_root();
        let place = Place::new();
        let first = order(root);
        place.store.order_pull(&first).unwrap();
        let (puller, halting) = (place.puller(), Arc::new(Halting(Arc::clone(&node), 3)));
        let running = tokio::spawn(async move {
            let ways = [Way::to(1, &halting)];
            puller.run(&first, &ways).await.unwrap()
        });
        sleep(Duration::from_secs(5)).await;
        assert_eq!(place.state(&root), Some(PullState::Pulling));

        assert!(place.store.remove(&public(), &root).unwrap(), "no such row");
        place.store.order_pull(&order(root)).unwrap();
        let ended = timeout(Duration::from_secs(10), running).await;

        assert_eq!(ended.map(Result::unwrap), Ok(None));
        assert_eq!(place.store.next_pull().unwrap(), Some(order(root)));
        let ways = [Way::to_holder(1, &node)];
        assert_eq!(place.pull(root, &ways).await, Some(held(&wanted)));
        place.assert_held(&wanted, &node);
    });
}

#[test]
fn an_order_that_waits_and_a_pull_that_failed_can_be_removed() {
    paused(|| async {
        let wanted = object(1, 5);
        let node = holder(&wanted);
        let root = *node.manifest().object_root();
        let place = Place::new();
        place.store.order_pull(&order(root)).unwrap();
        assert!(place.store.remove(&public(), &root).unwrap(), "it waits");
        assert_eq!(place.store.next_pull().unwrap(), None);

        let disk = BadDisk::new(Refused::Write(3), io::ErrorKind::StorageFull);
        let puller = place.puller().writing_to(disk);
        let ways = [Way::to_holder(1, &node)];
        let failed = Some(PullState::Failed(PullFailure::Disk));
        assert_eq!(place.pull_with(&puller, root, &ways).await, failed);
        assert!(place.store.remove(&public(), &root).unwrap(), "it failed");
        assert_eq!(place.state(&root), None);
        assert_eq!(place.files(), 0);
        assert_eq!(place.store.used_bytes().unwrap(), 0);
    });
}
