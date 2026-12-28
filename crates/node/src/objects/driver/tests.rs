// SPDX-License-Identifier: AGPL-3.0-only
//! The task of the pulls: which order comes next, whom it asks, and what a look that fails does.

use std::time::Duration;

use libp2p::{PeerId, swarm::dial_opts::DialOpts};
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::{
    block_protocol::ObjectUnavailable, challenge::CHALLENGE_NONCE_BYTES,
    object_manifest::ObjectRoot,
};
use tokio::time::{sleep, timeout};

use super::*;
use crate::{
    config::parse_peer_addr,
    logging::{subscriber, test_support::Capture},
    nonce_source::NonceSourceError,
    objects::{OBJECTS_DB_FILE, PullFailure, PullLinks, PullOrder, PullPeers, links::LinkWork},
};

/// Under the clock of the test, so nobody waits for it.
const BOUND: Duration = Duration::from_secs(10);

/// No pull here goes through another node, so none draws an order.
struct NoNonces;

impl NonceSource for NoNonces {
    fn fill(&self, _: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        Err(NonceSourceError)
    }
}

/// The store of a node beside the one of a command, and the task of its pulls.
struct Place {
    root: tempfile::TempDir,
    store: ObjectStore,
    running: tokio::task::JoinHandle<()>,
}

impl Place {
    fn new(links: Links) -> Self {
        let root = private_tempdir().unwrap();
        let of_node = Arc::new(Mutex::new(ObjectStore::open(root.path()).unwrap()));
        let cap = StoreCap::new(StoreCap::MIN_BYTES).unwrap();
        Self {
            store: ObjectStore::open(root.path()).unwrap(),
            running: tokio::spawn(run(of_node, cap, links, Arc::new(NoNonces))),
            root,
        }
    }

    /// Orders the object `name` of `network` from `peer`.
    fn order(&self, network: &NodeInstanceName, name: u8, peer: PeerId) -> PullOrder {
        let address = format!("/ip4/203.0.114.7/tcp/4001/p2p/{peer}");
        let order = PullOrder {
            network: network.clone(),
            root: ObjectRoot::new([name; 32]),
            peers: PullPeers::new(vec![parse_peer_addr(&address).unwrap()]).unwrap(),
        };
        self.store.order_pull(&order).unwrap();
        order
    }

    fn state(&self, order: &PullOrder) -> Option<PullState> {
        self.store.pull_state(&order.network, &order.root).unwrap()
    }

    /// Waits until `order` ended without the object.
    async fn failed(&self, order: &PullOrder) -> PullFailure {
        let ended = async {
            loop {
                if let Some(PullState::Failed(failure)) = self.state(order) {
                    return failure;
                }
                sleep(Duration::from_millis(100)).await;
            }
        };
        timeout(BOUND, ended).await.expect("the pull does not end")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.running.abort();
    }
}

fn nobody_asked(order: &PullOrder) -> PullFailure {
    PullFailure::Unavailable(ObjectUnavailable {
        object: order.root,
        holders_asked: 0,
    })
}

#[tokio::test(start_paused = true)]
async fn an_order_of_a_network_that_does_not_run_fails_and_holds_nobody_back() {
    let links = Links::default();
    let mut public = PullLinks::new(4, None);
    links.add(NodeInstanceName::public(), public.sender());
    let place = Place::new(links);
    let stopped = NodeInstanceName::new(&"0a".repeat(32)).unwrap();
    let first = place.order(&stopped, 1, PeerId::random());
    let peer = PeerId::random();
    let second = place.order(&NodeInstanceName::public(), 2, peer);

    assert_eq!(place.failed(&first).await, nobody_asked(&first));

    let work = timeout(BOUND, public.next_work()).await.unwrap();
    let LinkWork::Dial(dials) = work else {
        panic!("a stream before a connection");
    };
    let dialed: Vec<_> = dials.iter().map(DialOpts::get_peer_id).collect();
    assert_eq!(dialed, [Some(peer)]);
    assert_eq!(place.state(&second), Some(PullState::Ordered));
    public.dial_ended(dials[0].connection_id());
    assert_eq!(place.failed(&second).await, nobody_asked(&second));
}

/// The database is gone for a while, twice. The node goes on, and its log is not flooded.
#[tokio::test(start_paused = true)]
async fn looks_that_fail_write_one_line_and_the_next_order_is_taken() {
    let capture = Capture::default();
    // The test runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), None));
    let place = Place::new(Links::default());
    let raw = rusqlite::Connection::open(place.root.path().join(OBJECTS_DB_FILE)).unwrap();
    for _ in 0..2 {
        raw.execute_batch("ALTER TABLE objects RENAME TO away")
            .unwrap();
        sleep(Duration::from_secs(5)).await;
        raw.execute_batch("ALTER TABLE away RENAME TO objects")
            .unwrap();
        sleep(Duration::from_secs(5)).await;
    }
    drop(guard);
    let log = capture.text();
    let lines = log
        .lines()
        .filter(|line| line.contains("a look for the pulls"));
    assert_eq!(lines.count(), 2, "{log}");

    let order = place.order(&NodeInstanceName::public(), 1, PeerId::random());
    assert_eq!(place.failed(&order).await, nobody_asked(&order));
}

#[test]
fn the_owner_reads_how_each_pull_ended() {
    let failed = PullState::Failed(PullFailure::TooLong);
    let cases = [
        (Some(PullState::Held { object_len: 1 }), " INFO ", "is held"),
        (Some(failed), " WARN ", "failed"),
        (None, " INFO ", "the owner ended"),
    ];
    for (ended, level, words) in cases {
        let capture = Capture::default();
        tracing::subscriber::with_default(subscriber(capture.clone(), None), || {
            report("one", ended);
        });
        let log = capture.text();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains(level) && log.contains(words), "{log}");
        assert!(log.contains("one"), "{log}");
    }
}
