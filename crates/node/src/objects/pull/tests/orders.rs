// SPDX-License-Identifier: AGPL-3.0-only
//! The orders that wait: their number, their turn and their network.

use std::{sync::Arc, time::Duration};

use pigeon_platform::key_files::NodeInstanceName;
use pigeon_proto::object_manifest::ObjectRoot;
use tokio::time::sleep;

use super::{
    nodes::{Halting, Way},
    support::{Place, holder, object, order, paused, public},
};
use crate::objects::{PullOrder, PullOrderError, PullState};

/// The order number `name`, every second one of a private network.
fn numbered(name: u8) -> PullOrder {
    let network = if name.is_multiple_of(2) {
        public()
    } else {
        NodeInstanceName::new(&"0a".repeat(32)).unwrap()
    };
    PullOrder {
        network,
        ..order(ObjectRoot::new([name; 32]))
    }
}

fn is_refused(place: &Place, order: &PullOrder) -> bool {
    match place.store.order_pull(order) {
        Ok(()) => false,
        Err(PullOrderError::TooMany) => true,
        Err(PullOrderError::Store(error)) => panic!("{error}"),
    }
}

#[test]
fn a_second_order_waits_and_the_17th_is_refused() {
    paused(|| async {
        let place = Place::new();
        let node = holder(&object(1, 5));
        let first = order(*node.manifest().object_root());
        assert!(!is_refused(&place, &first));
        for name in 1..=15 {
            assert!(!is_refused(&place, &numbered(name)), "order {name}");
        }
        assert!(is_refused(&place, &numbered(16)), "16 wait already");
        let late = numbered(16);
        let state = place.store.pull_state(&late.network, &late.root);
        assert_eq!(state.unwrap(), None);
        assert_eq!(place.store.next_pull().unwrap(), Some(first.clone()));

        // The one that runs does not wait any more.
        let puller = place.puller();
        let (root, running) = (first.root, first.clone());
        let running = tokio::spawn(async move {
            let ways = [Way::to(1, &Arc::new(Halting(node, 3)))];
            puller.run(&running, &ways).await.unwrap()
        });
        sleep(Duration::from_secs(5)).await;
        assert_eq!(place.state(&root), Some(PullState::Pulling));
        assert!(!is_refused(&place, &numbered(16)));
        assert!(is_refused(&place, &numbered(17)), "one runs and 16 wait");
        let second = numbered(1);
        let state = place.store.pull_state(&second.network, &second.root);
        assert_eq!(state.unwrap(), Some(PullState::Ordered));
        // A start of the node goes on with the one that ran.
        assert_eq!(place.store.next_pull().unwrap(), Some(first));

        assert!(place.store.remove(&public(), &root).unwrap());
        assert_eq!(running.await.unwrap(), None);
        for name in 1..=16 {
            let next = numbered(name);
            assert_eq!(place.store.next_pull().unwrap(), Some(next.clone()));
            assert!(place.store.remove(&next.network, &next.root).unwrap());
        }
        assert_eq!(place.store.next_pull().unwrap(), None);
    });
}

/// The same order again takes no second place: both commands wait for one end.
#[test]
fn an_order_for_an_object_that_waits_takes_no_second_place() {
    let place = Place::new();
    for name in 1..=16 {
        assert!(!is_refused(&place, &numbered(name)), "order {name}");
    }
    assert!(!is_refused(&place, &numbered(3)));
    assert!(is_refused(&place, &numbered(17)));
    for name in 1..=16 {
        let next = numbered(name);
        assert_eq!(place.store.next_pull().unwrap(), Some(next.clone()));
        assert!(place.store.remove(&next.network, &next.root).unwrap());
    }
    assert_eq!(place.store.next_pull().unwrap(), None);
}
