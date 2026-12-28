// SPDX-License-Identifier: AGPL-3.0-only
//! What comes before the first block: the manifest, its root and the cap.

use pigeon_proto::block_protocol::BlockRequest;

use super::{
    nodes::{Says, Way},
    support::{CAP, Place, held, holder, object, paused},
};
use crate::objects::{PullFailure, PullState, stored_bytes, test_support::BLOCK};
use pigeon_proto::object_manifest::BlockSize;

/// 2^40 bytes, which have a number of stored bytes and do not fit.
const LONG: (u64, &str) = (
    1 << 40,
    "6f85a5df40ac65d4ab89278d0442c94a141c3c9363481c647ffec1f57f054bfc",
);
/// With the proofs of its blocks it has no number of 64 bits.
const LONGEST: (u64, &str) = (
    u64::MAX,
    "e64851d0cbeaa718c0e8f8a7074c718ff35ac9f07d609f9a12a68599d5c42163",
);

#[test]
fn a_manifest_over_the_cap_asks_for_no_block() {
    paused(|| async {
        let over_cap = PullFailure::OverCap {
            needed: stored_bytes(LONG.0, BlockSize::MIN).unwrap(),
            free: CAP,
        };
        for ((len, root), refused) in [(LONG, over_cap), (LONGEST, PullFailure::TooLong)] {
            let place = Place::new();
            let node = Says::of_len(len, root);
            let ended = place.pull(node.root(), &[Way::to(1, &node)]).await;
            assert_eq!(ended, Some(PullState::Failed(refused)), "{len} bytes");
            let manifest = BlockRequest::Manifest(node.root());
            assert_eq!(node.asked(), [manifest], "{len} bytes");
            assert_eq!(place.store.used_bytes().unwrap(), 0, "{len} bytes");
            assert_eq!(place.files(), 0, "{len} bytes");
        }
    });
}

/// The bytes of the other objects count, and the last byte of the cap can be used.
#[test]
fn an_object_that_just_fits_is_pulled_and_one_byte_less_room_refuses_it() {
    paused(|| async {
        let wanted = object(1, 15);
        let node = holder(&wanted);
        let needed = stored_bytes(wanted.len() as u64, BlockSize::MIN).unwrap();
        let space = usize::try_from(CAP - needed).unwrap();
        assert!(space < BLOCK, "one block, which has no proof");
        for (other, ended, requests) in [
            (space, Some(held(&wanted)), None),
            (
                space + 1,
                Some(PullState::Failed(PullFailure::OverCap {
                    needed,
                    free: needed - 1,
                })),
                Some(1),
            ),
        ] {
            let place = Place::new();
            place.import(&vec![7; other]);
            let before = node.requests();
            let root = *node.manifest().object_root();
            let pulled = place.pull(root, &[Way::to_holder(1, &node)]).await;
            assert_eq!(pulled, ended, "beside {other} bytes");
            if let Some(requests) = requests {
                assert_eq!(node.requests() - before, requests, "more than the manifest");
            } else {
                assert_eq!(place.store.used_bytes().unwrap(), CAP);
            }
        }
    });
}

#[test]
fn a_manifest_of_another_root_is_refused_and_the_next_source_is_asked() {
    paused(|| async {
        let (wanted, other) = (object(1, 5), object(2, 1));
        let (node, forged) = (holder(&wanted), holder(&other));
        let root = *node.manifest().object_root();
        let liar = Says::new(root, *forged.manifest().manifest());
        let place = Place::new();

        let ways = [Way::to(1, &liar), Way::to_holder(2, &node)];
        let ended = place.pull(root, &ways).await;

        assert_eq!(ended, Some(held(&wanted)));
        place.assert_held(&wanted, &node);
        let manifest = BlockRequest::Manifest(root);
        let asked = liar.asked();
        let manifests = asked.iter().filter(|request| **request == manifest);
        assert_eq!(manifests.count(), 1, "{asked:?}");
    });
}
