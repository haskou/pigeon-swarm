// SPDX-License-Identifier: AGPL-3.0-only
//! Both ends together over real TLS, `yamux` and the bulk behaviour.

use libp2p::futures::{AsyncWriteExt as _, future::join};

use super::{
    super::{ask_manifest, serve},
    assert_same, range, receive,
    stand_in::{Object, Shelf},
    timeouts,
};
use crate::bulk::tests::network::{Network, Setup};

#[tokio::test(start_paused = true)]
async fn one_stream_carries_a_manifest_and_two_ranges() {
    // Five blocks of 256 KiB and one of 7 bytes: more than a window.
    let object = Object::new(9, 18, 5 * 262_144 + 7);
    let shelf = Shelf::of(&[&object]);
    let mut network = Network::connect(&Setup::new(1, 1, 1), &[Setup::sender(1)]).await;
    let mut asking = network.open_one(0).await;
    let accepted = network.take_accepted().pop().expect("an accepted stream");

    let asked = async {
        let manifest = ask_manifest(&mut asking, object.root(), &timeouts()).await;
        let first = receive(&mut asking, &object, range(0, 2)).await;
        let second = receive(&mut asking, &object, range(2, 4)).await;
        (manifest, first, second, asking.close().await)
    };
    let both = network.drive(join(serve(accepted, &shelf), asked)).await;
    let (served, (manifest, first, second, closed)) = both.expect("two ends that finish");

    let manifest = manifest.ok();
    assert_eq!(manifest.as_deref(), Some(&object.manifest_answer()[2..]));
    for (received, indices) in [(first, vec![0, 1]), (second, vec![2, 3, 4, 5])] {
        assert_eq!(received.indices(), indices);
        assert!(received.error.is_none(), "{:?}", received.error);
        for block in received.blocks {
            assert_eq!(block.is_last(), block.index() == 5);
            let index = block.index();
            assert_same(&block.into_bytes(), &object.block(index));
        }
    }
    assert!(closed.is_ok(), "{closed:?}");
    assert!(served.is_ok(), "{served:?}");
    network.settle().await;
    assert_eq!(network.held_in_all(), 0);
}
