// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the re-check (ADR 0027 O1) over a real profile: its records
//! are really signed and the list a node serves is really observed, so a due
//! check shows as a raised notice. The draws are a script of chosen values and
//! the clock is moved by hand; only the node connection is a double, which
//! serves one list and counts the connections opened. The tests of `run` pause
//! the tokio clock (`start_paused`): a sleep ends only when the runtime has
//! nothing else to do, so every tick of the loop that falls inside a window runs
//! before the window ends, whatever the load of the host, and a deadline that
//! expires means the loop did not do the work.

use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::identifiers::NetworkId;
use pigeon_crypto::clock::{Timer, timeout};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::timer::TokioTimer;
use tokio::sync::Notify;

mod first_check;

use super::{NetworkNodes, OwnListRecheck, RecheckDraws};
use crate::test_network::sdk_network as network;
use crate::{
    error::{SdkError, TransportError},
    linking::ListNode,
    own_recheck::{OpenChecks, RecheckSettings, UniformDraw},
    port::DirectoryConnector,
    profile::{
        own_observation::tests::{Scene, device, new_key},
        tests::log_capture::Capture,
    },
};

/// The longest a test waits for the loop, in virtual time: a failing test ends,
/// it never hangs. The clock is paused, so an expired deadline costs no real time
/// and a mutant of the loop ends as a failed assertion, never as a TIMEOUT.
const DEADLINE: Duration = Duration::from_secs(5);

/// The tick of the loop in a test (virtual time: the tokio clock is paused).
const TEST_TICK: Duration = Duration::from_millis(5);

/// Answers `below(bound)` from a script and remembers every bound it was asked.
struct Script {
    values: RefCell<VecDeque<u64>>,
    bounds: RefCell<Vec<u64>>,
}

impl Script {
    fn of(values: &[u64]) -> Self {
        Self {
            values: RefCell::new(values.iter().copied().collect()),
            bounds: RefCell::new(Vec::new()),
        }
    }
}

impl UniformDraw for &Script {
    fn below(&self, bound: u64) -> u64 {
        self.bounds.borrow_mut().push(bound);
        self.values.borrow_mut().pop_front().unwrap_or(0)
    }
}

/// A directory that serves one list to every connection and notes the address
/// of each connection it was asked for.
struct Directory {
    list: Vec<u8>,
    asked: Mutex<Vec<String>>,
    /// Every connection fails, with a cause of its own.
    unreachable: bool,
}

impl Directory {
    fn serving(list: Vec<u8>) -> Self {
        Self {
            list,
            asked: Mutex::new(Vec::new()),
            unreachable: false,
        }
    }

    fn unreachable() -> Self {
        Self {
            unreachable: true,
            ..Self::serving(Vec::new())
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl DirectoryConnector for Directory {
    type Node = ListNode;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<ListNode, TransportError>> + Send {
        self.asked.lock().unwrap().push(address.to_owned());
        std::future::ready(if self.unreachable {
            Err(TransportError::connect(std::io::Error::other(
                "no route to the node",
            )))
        } else {
            Ok(ListNode::serving(self.list.clone()))
        })
    }
}

fn addresses(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

const fn minutes(count: u64) -> Duration {
    Duration::from_secs(count * 60)
}

/// A profile with its baseline, the key a served list adds and that list.
fn scene_with_a_newer_list() -> (Scene, DeviceAuthPublicKey, Vec<u8>) {
    let scene = Scene::new();
    scene.baseline();
    let added = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), added).unwrap();
    let list = scene.list(2, &devices);
    (scene, added, list)
}

fn notice_raised(scene: &Scene, added: DeviceAuthPublicKey) -> bool {
    scene
        .pending()
        .iter()
        .any(|stored| stored.notice().key() == Some((device(2), added)))
}

/// The driver over `scene`, `directory` and `networks` in a new open; the draws of
/// the interval and of the node are the two scripts.
fn recheck_of<'a>(
    scene: &'a Scene,
    directory: &'a Directory,
    clock: &ManualMonotonicClock,
    networks: Vec<NetworkNodes>,
    draws: RecheckDraws<&'a Script>,
) -> OwnListRecheck<'a, Directory, &'a Script> {
    let open = Arc::new(OpenChecks::new());
    recheck_in(scene, directory, clock, networks, draws, &open)
}

/// As [`recheck_of`], in an open that may know earlier checks.
fn recheck_in<'a, C: DirectoryConnector>(
    scene: &'a Scene,
    directory: &'a C,
    clock: &ManualMonotonicClock,
    networks: Vec<NetworkNodes>,
    draws: RecheckDraws<&'a Script>,
    open: &Arc<OpenChecks>,
) -> OwnListRecheck<'a, C, &'a Script> {
    OwnListRecheck::new(
        &scene.profile,
        directory,
        Arc::new(clock.clone()),
        networks,
        RecheckSettings::default(),
        draws,
        Arc::clone(open),
    )
    .with_tick(TEST_TICK)
}

/// Unlocks the schedule of `recheck` at the time its clock shows now, with every
/// first check behind it: each network draws its interval.
fn unlock<C: DirectoryConnector>(
    recheck: &OwnListRecheck<'_, C, &Script>,
    clock: &ManualMonotonicClock,
) {
    let networks: Vec<NetworkId> = recheck
        .networks
        .iter()
        .map(|nodes| nodes.network.clone())
        .collect();
    let now = pigeon_crypto::local_protection::MonotonicClock::now(clock);
    recheck.schedule().unlock(now, &networks);
    for network in &networks {
        recheck.schedule().note_fetch(now, network);
    }
}

/// A revocation dials these addresses, so they are the ones the caller gave, in their order.
#[test]
fn a_network_keeps_the_addresses_of_its_nodes_in_the_order_given() {
    let addresses = vec!["second.example".to_owned(), "first.example".to_owned()];

    let nodes = NetworkNodes::new(network(b"public"), addresses.clone());

    assert_eq!(nodes.addresses(), addresses);
}

#[tokio::test]
async fn a_due_network_gives_one_check_that_observes_the_served_list() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0]), Script::of(&[1]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(
            network(b"public"),
            addresses(&["a", "b"]),
        )],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);

    assert!(
        recheck.check_due().await.is_empty(),
        "nothing before 15 minutes"
    );
    clock.advance(minutes(15));
    let outcomes = recheck.check_due().await;

    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].0, network(b"public"));
    assert!(outcomes[0].1.is_ok());
    assert_eq!(
        directory.asked(),
        addresses(&["b"]),
        "the node beside the one of the mailbox"
    );
    assert!(notice_raised(&scene, added), "the served list was observed");
    assert!(
        recheck.check_due().await.is_empty(),
        "the check is not repeated before its next draw"
    );
}

#[tokio::test]
async fn a_locked_profile_gives_no_check() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0]), Script::of(&[0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );

    clock.advance(minutes(100));

    assert!(
        recheck.check_due().await.is_empty(),
        "nothing is due while locked"
    );
    assert!(directory.asked().is_empty(), "no connection while locked");
    assert!(!notice_raised(&scene, added));
}

#[tokio::test]
async fn another_fetch_of_the_own_list_resets_the_timer_of_its_network_only() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0, 0, 0, 0, 0]), Script::of(&[0, 0, 0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![
            NetworkNodes::new(network(b"public"), addresses(&["public-node"])),
            NetworkNodes::new(network(b"private"), addresses(&["private-node"])),
        ],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);

    clock.advance(minutes(10));
    recheck.note_fetch(&network(b"public"));
    clock.advance(minutes(5));
    let at_fifteen = recheck.check_due().await;
    clock.advance(minutes(9));
    let at_twenty_four = recheck.check_due().await;
    clock.advance(minutes(1));
    let at_twenty_five = recheck.check_due().await;

    let networks_of = |outcomes: &[(NetworkId, Result<(), SdkError>)]| -> Vec<NetworkId> {
        outcomes
            .iter()
            .map(|(network, _)| network.clone())
            .collect()
    };
    assert_eq!(networks_of(&at_fifteen), vec![network(b"private")]);
    assert!(
        at_twenty_four.is_empty(),
        "the reset network is not due at 24"
    );
    assert_eq!(networks_of(&at_twenty_five), vec![network(b"public")]);
}

#[tokio::test]
async fn the_node_draw_and_the_interval_draw_are_separate_sources() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0]), Script::of(&[1]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(
            network(b"public"),
            addresses(&["a", "b", "c"]),
        )],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);
    clock.advance(minutes(15));

    recheck.check_due().await;

    assert_eq!(directory.asked(), addresses(&["c"]));
    assert_eq!(
        *node.bounds.borrow(),
        vec![2],
        "the node draw is over the 2 nodes beside the one of the mailbox"
    );
    assert_eq!(
        *interval.bounds.borrow(),
        vec![1_801, 1_801, 1_801],
        "the interval draw is over 15 to 45 minutes: at unlock, at the start of the check and after it"
    );
}

#[tokio::test]
async fn a_failed_check_is_reported_for_its_network_and_does_not_stop_the_others() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0, 0]), Script::of(&[0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![
            NetworkNodes::new(network(b"empty"), Vec::new()),
            NetworkNodes::new(network(b"public"), addresses(&["a"])),
        ],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);
    clock.advance(minutes(15));

    let outcomes = recheck.check_due().await;

    assert!(matches!(outcomes[0].1, Err(SdkError::NoNodeAddress)));
    assert!(outcomes[1].1.is_ok());
    assert!(notice_raised(&scene, added));
}

/// Each test that installs the global capture runs in a process of its own.
#[tokio::test]
async fn a_failed_check_logs_the_whole_chain_of_its_cause_once() {
    let capture = Capture::install();
    let (scene, _added, _list) = scene_with_a_newer_list();
    let directory = Directory::unreachable();
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0]), Script::of(&[0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);
    clock.advance(minutes(15));

    recheck.check_and_log().await;

    let logged = capture.text();
    assert!(
        logged.contains("the re-check of the own device list failed"),
        "{logged}"
    );
    assert_eq!(
        logged
            .matches("cannot connect to the node: no route to the node")
            .count(),
        1,
        "{logged}"
    );
}

#[tokio::test]
async fn a_profile_that_published_no_records_opens_no_connection() {
    let scene = Scene::new();
    let directory = Directory::serving(Vec::new());
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0]), Script::of(&[0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    unlock(&recheck, &clock);
    clock.advance(minutes(15));

    let outcomes = recheck.check_due().await;

    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].1.is_ok());
    assert!(directory.asked().is_empty(), "nothing to compare with");
}

/// Polls `condition` until it holds; ends the test at [`DEADLINE`].
async fn until(condition: impl FnMut() -> bool) {
    crate::test_wait::until(DEADLINE, condition).await;
}

#[tokio::test(start_paused = true)]
async fn run_checks_a_due_network_and_stops_at_the_stop_signal() {
    let (scene, added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0, 0]), Script::of(&[0]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );
    let stop = Notify::new();

    let control = async {
        until(|| recheck.schedule().is_running()).await;
        // Ten ticks of the loop run in this sleep, each one reading the clock.
        TokioTimer.sleep(TEST_TICK * 10).await;
        assert_eq!(
            directory.asked().len(),
            1,
            "the first check ran, none before the next draw is due"
        );
        clock.advance(minutes(15));
        until(|| directory.asked().len() == 2).await;
        stop.notify_one();
    };
    timeout(&TokioTimer, DEADLINE, async {
        tokio::join!(recheck.run(stop.notified()), control)
    })
    .await
    .expect("the run ended before the deadline");

    assert_eq!(directory.asked(), addresses(&["a", "a"]), "two checks");
    assert!(notice_raised(&scene, added));
    assert!(
        !recheck.schedule().is_running(),
        "the run locked the schedule at its end"
    );
    clock.advance(minutes(100));
    assert!(
        recheck.check_due().await.is_empty(),
        "nothing after the lock"
    );
    assert_eq!(directory.asked().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn the_run_after_a_lock_draws_again() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let (interval, node) = (Script::of(&[0, 60]), Script::of(&[]));
    let recheck = recheck_of(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
        RecheckDraws {
            interval: &interval,
            node: &node,
        },
    );

    for (round, due) in [
        (0, minutes(15)),
        (1, minutes(20) + minutes(15) + Duration::from_secs(60)),
    ] {
        let stop = Notify::new();
        if round == 1 {
            clock.advance(minutes(20));
        }
        let control = async {
            until(|| recheck.schedule().is_running()).await;
            assert_eq!(recheck.schedule().next_due(), Some(due), "round {round}");
            stop.notify_one();
        };
        timeout(&TokioTimer, DEADLINE, async {
            tokio::join!(recheck.run(stop.notified()), control)
        })
        .await
        .expect("the run ended before the deadline");
    }

    assert_eq!(interval.bounds.borrow().len(), 2, "one draw per unlock");
}

/// The re-check on the production draws of the profile, over `directory`.
fn production_recheck<'a>(
    scene: &'a Scene,
    directory: &'a Directory,
    clock: &ManualMonotonicClock,
    networks: Vec<NetworkNodes>,
) -> OwnListRecheck<'a, Directory> {
    let wall_clock: Arc<dyn pigeon_crypto::clock::Clock> =
        Arc::new(pigeon_platform::clock::SystemClock);
    OwnListRecheck::of_profile(
        &scene.profile,
        directory,
        &wall_clock,
        Arc::new(clock.clone()),
        networks,
        RecheckSettings::default(),
        Arc::new(OpenChecks::new()),
    )
    .with_tick(TEST_TICK)
}

#[tokio::test]
async fn the_production_draws_put_every_second_check_between_fifteen_and_forty_five_minutes() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let recheck = production_recheck(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(network(b"public"), addresses(&["a"]))],
    );
    let networks = [network(b"public")];

    let mut seconds = std::collections::BTreeSet::new();
    for _ in 0..40 {
        recheck.schedule().unlock(Duration::ZERO, &networks);
        recheck.schedule().note_fetch(Duration::ZERO, &networks[0]);
        let second = recheck.schedule().next_due().unwrap();
        assert!(
            (minutes(15)..=minutes(45)).contains(&second),
            "a second check at {second:?}"
        );
        seconds.insert(second);
    }

    assert!(
        seconds.len() > 10,
        "the draws vary: {} values",
        seconds.len()
    );
}

#[tokio::test]
async fn the_production_node_draw_reaches_every_node_but_the_mailbox_node_over_many_checks() {
    let (scene, _added, list) = scene_with_a_newer_list();
    let directory = Directory::serving(list);
    let clock = ManualMonotonicClock::stopped();
    let recheck = production_recheck(
        &scene,
        &directory,
        &clock,
        vec![NetworkNodes::new(
            network(b"public"),
            addresses(&["a", "b", "c"]),
        )],
    );
    recheck
        .schedule()
        .unlock(Duration::ZERO, &[network(b"public")]);

    for _ in 0..40 {
        clock.advance(minutes(45));
        assert_eq!(
            recheck.check_due().await.len(),
            1,
            "one check per 45 minutes"
        );
    }

    let asked: std::collections::BTreeSet<String> = directory.asked().into_iter().collect();
    assert_eq!(asked, addresses(&["b", "c"]).into_iter().collect());
}

/// ADR 0013 rows 33 and 34: the interval and the node are two uses with two
/// registered domains, so their counters never share a value space.
#[tokio::test]
async fn the_production_recheck_draws_the_interval_and_the_node_under_their_own_domains() {
    let scene = Scene::new();
    let directory = Directory::serving(Vec::new());
    let clock = ManualMonotonicClock::stopped();
    let recheck = production_recheck(&scene, &directory, &clock, Vec::new());

    assert_eq!(
        recheck.schedule().draw.purpose(),
        pigeon_crypto::random::uniform::UniformUse::RecheckInterval
    );
    assert_eq!(
        recheck.node_draw.purpose(),
        pigeon_crypto::random::uniform::UniformUse::RecheckNode
    );
}
