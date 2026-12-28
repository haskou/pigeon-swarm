// SPDX-License-Identifier: AGPL-3.0-only
//! What the writes of the members of a private network do to the refusals of a stranger
//! (ADR 0038 section 2.3). Here the work of a refusal, without the node before it; in
//! `through_the_node` what a client sees. Run on demand, in release, as the module
//! `memory_rss` says, with `client_networks::refusal_time` as the filter.

mod load;
mod through_the_node;

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use pigeon_node::networks::PRIVATE_REFUSAL_FLOOR;
use pigeon_proto::mailbox_v1::Response;

use self::load::{Turns, machine_load, measured_node};
use super::{
    requests::{Asker, Said, Sets},
    support::{ONE, TWO, admitted_register, ask_set, fill_account, id},
};
use crate::common::{
    mailbox_owner::Owner,
    records::{Account, Device},
};

/// The rounds of every request beside each number of writers.
const ROUNDS: usize = 200;
/// How many members write at once.
const WRITERS: [usize; 5] = [0, 1, 2, 4, 8];

/// The refusals of [`ROUNDS`] rounds, the fastest first, each with its kind.
struct Refusals(Vec<(Duration, usize)>);

impl Refusals {
    fn new(said: &[Said]) -> Self {
        let mut refusals: Vec<_> = said.iter().map(|said| (said.took, said.kind)).collect();
        refusals.sort_unstable();
        Self(refusals)
    }

    fn slowest(&self) -> Duration {
        self.0.last().unwrap().0
    }

    fn print(&self, writers: usize, turns: usize) {
        let at = |percent: usize| self.0[(self.0.len() - 1) * percent / 100].0;
        let (slowest, kind) = self.0.last().unwrap();
        println!(
            "{writers} writers, {turns} blobs stored and confirmed: {} refusals, half under {:?}, \
             99 of 100 under {:?}, slowest {slowest:?} (kind {kind}); load {}",
            self.0.len(),
            at(50),
            at(99),
            machine_load(),
        );
    }
}

/// Every request of a stranger, again and again, to the sets that answer it: the one of
/// a network that holds the account and the mailbox, and an empty one for whatever needs
/// an account. Alone, and while members write into the network without a pause.
#[ignore = "a measurement; run on demand in release"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_slowest_refusal_of_a_node_with_three_networks_is_under_the_floor() {
    let most = WRITERS[WRITERS.len() - 1];
    let mut node = measured_node(most + 1);
    let networks = node.networks.take().unwrap();
    let set = |network| networks.served(&id(network)).unwrap();
    let (account, device, owner) = (Account::alice(), Device::new(1), Owner::new());
    fill_account(&node, ONE, &account, &device);
    let members: Vec<_> = (0..most).map(|_| Owner::new()).collect();
    for owner in members.iter().chain([&owner]) {
        let register = admitted_register(&node, ONE, owner);
        assert_eq!(ask_set(&node, set(ONE), &register), Response::Register);
    }
    let served = node.serve().await;
    let asker = Asker {
        served: &served,
        scope: ONE,
        network: ONE,
        account: &account,
        device: &device,
        mailbox: &owner,
        version: 1,
        holds_keys: false,
    };
    // Nobody is in the other network: it answers as the empty set does.
    let sets = Sets {
        held_by_a_key: set(ONE),
        others: set(TWO),
    };

    let mut slow = Vec::new();
    for writers in WRITERS {
        let stop = AtomicBool::new(false);
        let (said, stored) = std::thread::scope(|threads| {
            let writing: Vec<_> = members[..writers]
                .iter()
                .map(|member| {
                    threads.spawn(|| {
                        let mut turns = Turns::of(member);
                        while !stop.load(Ordering::Relaxed) {
                            for request in turns.next_requests() {
                                let answer = ask_set(&served.node, set(ONE), &request);
                                assert!(!matches!(answer, Response::Error(_)), "{answer:?}");
                            }
                        }
                        turns.count()
                    })
                })
                .collect();
            let said = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let mut said = Vec::new();
                    for _ in 0..ROUNDS {
                        said.extend(asker.ask_sets(&sets).await);
                    }
                    said
                })
            });
            stop.store(true, Ordering::Relaxed);
            let stored: usize = writing.into_iter().map(|one| one.join().unwrap()).sum();
            (said, stored)
        });
        let refusals = Refusals::new(&said);
        refusals.print(writers, stored);
        assert_eq!(writers == 0, stored == 0);
        if refusals.slowest() >= PRIVATE_REFUSAL_FLOOR {
            slow.push((writers, refusals.slowest()));
        }
    }
    assert_eq!(slow, [], "refusals whose work took 50 ms or more");
}
