// SPDX-License-Identifier: AGPL-3.0-only
//! The first checks of one open of the profile (ADR 0027 O1 and section 10): what runs at the
//! start, beside which node, and what comes after a check that failed.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{monotonic::ManualMonotonicClock, timer::TokioTimer};
use pigeon_proto::identity_records::MAX_NETWORKS;
use tokio::sync::Notify;

use super::{
    DEADLINE, Directory, Script, TEST_TICK, addresses, minutes, notice_raised, recheck_in,
    scene_with_a_newer_list, until,
};
use crate::{
    error::TransportError,
    linking::ListNode,
    own_recheck::{NetworkNodes, OpenChecks, driver::RecheckDraws},
    port::DirectoryConnector,
    profile::own_observation::tests::Scene,
    test_network::sdk_network as network,
};

/// Serves one list at every address but `silent`, whose connections never answer.
struct OneSilentNode {
    list: Vec<u8>,
    silent: &'static str,
    asked: Mutex<Vec<String>>,
}

impl DirectoryConnector for OneSilentNode {
    type Node = ListNode;

    async fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<ListNode, TransportError> {
        self.asked.lock().unwrap().push(address.to_owned());
        if address == self.silent {
            std::future::pending::<()>().await;
        }
        Ok(ListNode::serving(self.list.clone()))
    }
}

fn public_at(names: &[&str]) -> Vec<NetworkNodes> {
    vec![NetworkNodes::new(network(b"public"), addresses(names))]
}

/// Runs one start of the re-check of `scene` over `networks` while `work` runs, in `open`.
async fn while_running<C: DirectoryConnector>(
    (scene, directory, clock): (&Scene, &C, &ManualMonotonicClock),
    open: &Arc<OpenChecks>,
    networks: Vec<NetworkNodes>,
    work: impl Future<Output = ()>,
) {
    let (interval, node) = (Script::of(&[]), Script::of(&[]));
    let draws = RecheckDraws {
        interval: &interval,
        node: &node,
    };
    let recheck = recheck_in(scene, directory, clock, networks, draws, open);
    let stop = Notify::new();
    let work = async {
        work.await;
        stop.notify_one();
    };
    timeout(&TokioTimer, DEADLINE, async {
        tokio::join!(recheck.run(stop.notified()), work)
    })
    .await
    .expect("the run ended before the deadline");
}

/// Whether a send of the network of [`public_at`] has to wait now.
async fn a_send_waits(open: &OpenChecks) -> bool {
    let public = network(b"public");
    let mut wait = pin!(open.first_check_over(public.as_proto(), &TokioTimer));
    tokio::select! {
        biased;
        () = &mut wait => false,
        () = std::future::ready(()) => true,
    }
}

/// Lets the loop read the clock many times.
async fn many_ticks() {
    TokioTimer.sleep(TEST_TICK * 10).await;
}

#[tokio::test(start_paused = true)]
async fn the_run_checks_every_network_before_its_first_sleep() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let networks = vec![
        NetworkNodes::new(network(b"a"), addresses(&["node-a"])),
        NetworkNodes::new(network(b"b"), addresses(&["node-b"])),
    ];

    while_running(
        (&scene, &directory, &clock),
        &Arc::new(OpenChecks::new()),
        networks,
        // One pass of the runtime, no time: the run was polled once.
        tokio::task::yield_now(),
    )
    .await;

    assert_eq!(directory.asked(), addresses(&["node-a", "node-b"]));
    assert!(notice_raised(&scene, added));
}

#[tokio::test(start_paused = true)]
async fn a_network_named_twice_is_asked_once_at_its_first_entry() {
    let (scene, _added, _list) = scene_with_a_newer_list();
    let directory = Directory::unreachable();
    let clock = ManualMonotonicClock::stopped();
    let networks = vec![
        NetworkNodes::new(network(b"a"), addresses(&["first"])),
        NetworkNodes::new(network(b"b"), addresses(&["other"])),
        NetworkNodes::new(network(b"a"), addresses(&["second"])),
    ];

    while_running(
        (&scene, &directory, &clock),
        &Arc::new(OpenChecks::new()),
        networks,
        async {
            many_ticks().await;
            assert_eq!(directory.asked(), addresses(&["first", "other"]));
            clock.advance(minutes(5));
            until(|| directory.asked().len() >= 4).await;
            many_ticks().await;
        },
    )
    .await;

    assert_eq!(
        directory.asked(),
        addresses(&["first", "other", "first", "other"])
    );
}

#[tokio::test(start_paused = true)]
async fn one_network_over_the_most_runs_at_the_next_tick() {
    let (scene, _added, _list) = scene_with_a_newer_list();
    let directory = Directory::unreachable();
    let clock = ManualMonotonicClock::stopped();
    let names: Vec<String> = (0..=MAX_NETWORKS).map(|n| format!("node-{n}")).collect();
    let networks = names
        .iter()
        .map(|name| NetworkNodes::new(network(name.as_bytes()), vec![name.clone()]))
        .collect();

    while_running(
        (&scene, &directory, &clock),
        &Arc::new(OpenChecks::new()),
        networks,
        async {
            tokio::task::yield_now().await;
            assert_eq!(directory.asked(), names[..MAX_NETWORKS], "the first round");
            many_ticks().await;
        },
    )
    .await;

    assert_eq!(directory.asked(), names, "each once, the last at the next");
}

#[tokio::test(start_paused = true)]
async fn a_silent_node_does_not_hold_the_check_of_another_network() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = OneSilentNode {
        list,
        silent: "silent",
        asked: Mutex::new(Vec::new()),
    };
    let clock = ManualMonotonicClock::stopped();
    let networks = vec![
        NetworkNodes::new(network(b"a"), addresses(&["silent"])),
        NetworkNodes::new(network(b"b"), addresses(&["node-b"])),
    ];

    while_running(
        (&scene, &directory, &clock),
        &Arc::new(OpenChecks::new()),
        networks,
        until(|| notice_raised(&scene, added)),
    )
    .await;

    assert_eq!(
        *directory.asked.lock().unwrap(),
        addresses(&["silent", "node-b"])
    );
}

#[tokio::test(start_paused = true)]
async fn a_first_check_that_failed_is_tried_again_after_the_stated_wait() {
    let (scene, _added, _list) = scene_with_a_newer_list();
    let directory = Directory::unreachable();
    let clock = ManualMonotonicClock::stopped();

    while_running(
        (&scene, &directory, &clock),
        &Arc::new(OpenChecks::new()),
        public_at(&["a"]),
        async {
            many_ticks().await;
            assert_eq!(directory.asked().len(), 1, "one check at the start");
            for tries in 2..5 {
                clock.advance(minutes(4) + Duration::from_secs(59));
                many_ticks().await;
                assert_eq!(directory.asked().len(), tries - 1, "not before 5 minutes");
                clock.advance(Duration::from_secs(1));
                until(|| directory.asked().len() == tries).await;
            }
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_failure_after_a_check_that_worked_waits_the_interval() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let (serving, failing) = (Directory::serving(list), Directory::unreachable());
    let clock = ManualMonotonicClock::stopped();
    let open = Arc::new(OpenChecks::new());
    while_running(
        (&scene, &serving, &clock),
        &open,
        public_at(&["a"]),
        many_ticks(),
    )
    .await;
    assert_eq!(serving.asked().len(), 1);

    while_running(
        (&scene, &failing, &clock),
        &open,
        public_at(&["a"]),
        async {
            clock.advance(minutes(15));
            until(|| failing.asked().len() == 1).await;
            clock.advance(minutes(14));
            many_ticks().await;
            assert_eq!(failing.asked().len(), 1, "no try 5 minutes after it");
            clock.advance(minutes(1));
            until(|| failing.asked().len() == 2).await;
            clock.advance(minutes(14));
            many_ticks().await;
            assert_eq!(failing.asked().len(), 2, "nor after the second failure");
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_second_start_in_one_open_asks_no_node_again() {
    let (scene, _added, list) = scene_with_a_newer_list();
    for directory in [Directory::serving(list), Directory::unreachable()] {
        let clock = ManualMonotonicClock::stopped();
        let open = Arc::new(OpenChecks::new());

        for _ in 0..3 {
            let parts = (&scene, &directory, &clock);
            while_running(parts, &open, public_at(&["a"]), many_ticks()).await;
        }

        assert_eq!(directory.asked().len(), 1, "one check for three starts");
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_open_checks_again() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();

    for opens in 1..4 {
        let open = Arc::new(OpenChecks::new());
        let parts = (&scene, &directory, &clock);
        while_running(parts, &open, public_at(&["a"]), many_ticks()).await;
        assert_eq!(directory.asked().len(), opens);
    }
}

/// The controls are the scenes themselves: the same run on a published profile asks a node.
#[tokio::test(start_paused = true)]
async fn a_removed_or_unpublished_profile_opens_no_connection() {
    let (removed, unpublished, restoring) = (Scene::new(), Scene::new(), Scene::new());
    removed.remove_this_device();
    // What a recovery that was not finished leaves: its mark, and no record of its own.
    restoring.damage("recovery.made.v1", &[1]);
    assert!(restoring.profile.made_by_recovery().unwrap());
    for scene in [removed, unpublished, restoring] {
        let directory = Directory::serving(Vec::new());
        let clock = ManualMonotonicClock::stopped();
        let open = Arc::new(OpenChecks::new());

        let parts = (&scene, &directory, &clock);
        while_running(parts, &open, public_at(&["a"]), async {
            many_ticks().await;
            assert!(!a_send_waits(&open).await, "there is nothing to check");
            clock.advance(minutes(14));
            many_ticks().await;
        })
        .await;

        assert!(directory.asked().is_empty(), "nothing to check, no retry");
    }
}

/// A re-check that is stopped, or dropped with its caller, holds no send.
#[tokio::test(start_paused = true)]
async fn a_stopped_check_releases_the_sends_and_a_later_one_holds_none() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = OneSilentNode {
        list,
        silent: "a",
        asked: Mutex::new(Vec::new()),
    };
    let clock = ManualMonotonicClock::stopped();
    let open = Arc::new(OpenChecks::new());
    assert!(!a_send_waits(&open).await, "no check runs yet");

    let parts = (&scene, &directory, &clock);
    while_running(parts, &open, public_at(&["a"]), async {
        many_ticks().await;
        assert!(a_send_waits(&open).await, "the check runs");
    })
    .await;

    assert!(!a_send_waits(&open).await, "the check was stopped");

    clock.advance(minutes(5));
    let parts = (&scene, &directory, &clock);
    while_running(parts, &open, public_at(&["a"]), async {
        until(|| directory.asked.lock().unwrap().len() == 2).await;
        assert!(
            !a_send_waits(&open).await,
            "only the first check holds a send"
        );
    })
    .await;
}

#[tokio::test]
async fn a_check_never_asks_the_mailbox_node_when_another_is_given() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let clock = ManualMonotonicClock::stopped();
    // The node of the mailbox is the first, here under two addresses.
    let nodes = [
        "/dns4/one/tcp/1/p2p/mailbox",
        "/dns4/two/tcp/1/p2p/other",
        "/dns4/one/udp/1/p2p/mailbox",
        "/dns4/three/tcp/1/p2p/third",
    ];

    for (draw, asked) in [(0, nodes[1]), (1, nodes[3]), (9, nodes[3])] {
        let directory = Directory::serving(list.clone());
        let (interval, node) = (Script::of(&[]), Script::of(&[draw]));
        let draws = RecheckDraws {
            interval: &interval,
            node: &node,
        };
        let open = Arc::new(OpenChecks::new());
        let recheck = recheck_in(&scene, &directory, &clock, public_at(&nodes), draws, &open);
        recheck
            .schedule()
            .unlock(Duration::ZERO, &[network(b"public")]);

        recheck.check_due().await;

        assert_eq!(directory.asked(), addresses(&[asked]), "a draw of {draw}");
        assert_eq!(*node.bounds.borrow(), vec![2], "two nodes are left");
    }
}

#[tokio::test(start_paused = true)]
async fn a_check_uses_the_only_node() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let clock = ManualMonotonicClock::stopped();
    let one_node_twice = ["/dns4/one/tcp/1/p2p/only", "/dns4/one/udp/1/p2p/only"];
    for nodes in [&one_node_twice[..1], &one_node_twice[..]] {
        let directory = Directory::serving(list.clone());
        let open = Arc::new(OpenChecks::new());

        let parts = (&scene, &directory, &clock);
        while_running(parts, &open, public_at(nodes), many_ticks()).await;

        assert_eq!(directory.asked(), addresses(&nodes[..1]));
    }
}

/// Two first checks started; the one of `quick` ended and the one of `silent` runs on.
#[tokio::test(start_paused = true)]
async fn the_wait_for_every_first_check_lasts_until_the_last_of_them_is_over() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = OneSilentNode {
        list,
        silent: "silent",
        asked: Mutex::new(Vec::new()),
    };
    let clock = ManualMonotonicClock::stopped();
    let open = Arc::new(OpenChecks::new());
    let networks = vec![
        NetworkNodes::new(network(b"a"), addresses(&["quick"])),
        NetworkNodes::new(network(b"b"), addresses(&["silent"])),
    ];
    let every = open.every_first_check_over(&TokioTimer);
    timeout(&TokioTimer, Duration::from_millis(1), every)
        .await
        .expect("no check was started, so nothing is waited for");

    while_running((&scene, &directory, &clock), &open, networks, async {
        until(|| directory.asked.lock().unwrap().len() == 2).await;
        clock.advance(Duration::from_secs(6));
        let step = Duration::from_millis(100);
        let mut waited = Duration::ZERO;
        let mut every = pin!(open.every_first_check_over(&TokioTimer));
        loop {
            tokio::select! {
                biased;
                () = &mut every => break,
                () = TokioTimer.sleep(step) => waited += step,
            }
        }

        assert!(
            waited.abs_diff(Duration::from_secs(4)) <= step,
            "the rest of ten seconds: {waited:?}"
        );
    })
    .await;
}
