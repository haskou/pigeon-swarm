// SPDX-License-Identifier: AGPL-3.0-only
//! A pull that goes on: it checks what the disk has and asks only for the rest.

use std::{fs, io, sync::Arc, time::Duration};

use tokio::time::timeout;

use super::{
    disk::{BadDisk, Refused},
    nodes::{Halting, Way},
    support::{Place, held, holder, object, order, paused},
};
use crate::objects::{PullFailure, PullState, test_support::BLOCK};

/// More than half of the cap: a pull that goes on must not count its bytes twice.
const BLOCKS: usize = 9;
/// The blocks that come before the node stops.
const FIRST: usize = 3;

#[test]
fn a_pull_goes_on_after_a_restart_and_asks_only_for_the_missing_blocks() {
    paused(|| async {
        // Block 1 loses a byte of its ciphertext, or of its proof, while the node is off.
        for (damaged, asked_again) in [(None, 0), (Some("blocks"), 1), (Some("proofs"), 1)] {
            let wanted = object(1, BLOCKS);
            let node = holder(&wanted);
            let root = *node.manifest().object_root();
            let place = Place::new();
            let order = order(root);
            place.store.order_pull(&order).unwrap();
            let halting = Arc::new(Halting(Arc::clone(&node), FIRST as u64));
            // The node stops: what it was doing is dropped.
            let puller = place.puller();
            let ways = [Way::to(1, &halting)];
            let stopped = timeout(Duration::from_secs(5), puller.run(&order, &ways)).await;
            assert!(stopped.is_err(), "it ended before: {stopped:?}");
            drop((puller, ways));
            assert_eq!(place.state(&root), Some(PullState::Pulling));
            assert_eq!(place.store.next_pull().unwrap(), Some(order.clone()));

            if let Some(kind) = damaged {
                let file = place.file(&root, kind);
                let mut bytes = fs::read(&file).unwrap();
                let in_block_1 = if kind == "blocks" {
                    BLOCK + 9
                } else {
                    4 * 32 + 9
                };
                bytes[in_block_1] ^= 1;
                fs::write(&file, bytes).unwrap();
            }
            // The start sweeps, and an import does too.
            assert_eq!(place.store.sweep().unwrap(), 0);
            place.import(b"another object");

            let served = node.served();
            let ways = [Way::to_holder(1, &node)];
            let ended = place.puller().run(&order, &ways).await.unwrap();

            assert_eq!(ended, Some(held(&wanted)), "{damaged:?}");
            let asked = node.served() - served;
            assert_eq!(asked, BLOCKS - FIRST + asked_again, "{damaged:?}");
            place.assert_held(&wanted, &node);
            assert_eq!(place.store.next_pull().unwrap(), None);
        }
    });
}

/// It has no proof whose slot could tell that the block is there.
#[test]
fn an_object_of_one_block_that_is_on_the_disk_is_not_asked_for_again() {
    paused(|| async {
        let wanted = object(1, 1);
        let node = holder(&wanted);
        let root = *node.manifest().object_root();
        let place = Place::new();
        let disk = BadDisk::new(Refused::Sync, io::ErrorKind::Other);
        let puller = place.puller().writing_to(disk);
        let ways = [Way::to_holder(1, &node)];
        let failed = Some(PullState::Failed(PullFailure::Disk));
        assert_eq!(place.pull_with(&puller, root, &ways).await, failed);
        assert_eq!(node.served(), 1);

        assert_eq!(place.pull(root, &ways).await, Some(held(&wanted)));

        assert_eq!(node.served(), 1);
        place.assert_held(&wanted, &node);
    });
}
