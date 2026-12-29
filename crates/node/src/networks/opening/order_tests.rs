// SPDX-License-Identifier: AGPL-3.0-only
//! The private networks open beside each other, and what the start makes of
//! them does not depend on which one ends first. Real files, opened as the node
//! opens them; only the moment at which each thread ends is set by the test.

use std::{
    collections::BTreeSet,
    fs,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    sync::Condvar,
    time::Duration,
};

use super::*;
use crate::{
    intro::wiring::INTRO_DB_FILE,
    logging::{subscriber, test_support::Capture},
    networks::test_support::{ONE, Scene, THREE, THREE_NETWORKS, TWO, id},
    store::mailbox_byte_cap,
};

/// Every order in which the threads of [`ONE`], [`TWO`] and [`THREE`] can end.
const ORDERS: [[&str; 3]; 6] = [
    [ONE, TWO, THREE],
    [ONE, THREE, TWO],
    [TWO, ONE, THREE],
    [TWO, THREE, ONE],
    [THREE, ONE, TWO],
    [THREE, TWO, ONE],
];
/// Longer than any thread here needs for its files.
const WAIT: Duration = Duration::from_secs(60);
/// Longer than a thread needs from its turn to its end.
const GAP: Duration = Duration::from_millis(20);

/// Lets threads end one after the other.
struct Turns {
    order: [NetworkId; 3],
    ended: Mutex<usize>,
    next: Condvar,
}

impl Turns {
    fn new(order: [&str; 3]) -> Self {
        Self {
            order: order.map(id),
            ended: Mutex::new(0),
            next: Condvar::new(),
        }
    }

    /// Returns when it is the turn of the thread of `network` to end.
    fn wait_for(&self, network: &NetworkId) {
        let turn = self.order.iter().position(|one| one == network).unwrap();
        let ended = self.ended.lock().unwrap();
        let (mut ended, waited) = self
            .next
            .wait_timeout_while(ended, WAIT, |ended| *ended != turn)
            .unwrap();
        assert!(!waited.timed_out(), "the networks open one after the other");
        // The thread before this one has only its return left.
        thread::sleep(GAP);
        *ended += 1;
        self.next.notify_all();
    }
}

/// What a start makes of the private networks.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// The networks that it serves, or the text of the error that stops it.
    served: Result<BTreeSet<Vec<u8>>, String>,
    /// The errors in the log, in their order.
    errors: Vec<String>,
}

/// What the sets of `scene` under `root` are opened with.
fn opening<'node>(scene: &'node Scene, root: &'node Path) -> Opening<'node> {
    Opening {
        config: &scene.config,
        shared: &scene.shared,
        public: &scene.public,
        root,
    }
}

/// Opens the private networks of `scene`, whose threads end in `order`. The
/// mailboxes of `too_full` do not fit their share.
fn opened_in(scene: &Scene, order: [&str; 3], too_full: &[&str]) -> Outcome {
    let root = files::root(&scene.config.data_dir).unwrap();
    let opening = opening(scene, &root);
    let networks = scene.config.private_networks().unwrap();
    let networks: Vec<_> = networks.iter().collect();
    let turns = Turns::new(order);
    let open = |one: &Wanted<'_>| {
        let opened = if too_full.iter().any(|name| one.network.id() == &id(name)) {
            Err(does_not_fit())
        } else {
            opening.private_set(one)
        };
        turns.wait_for(one.network.id());
        opened
    };
    let log = Capture::default();
    let sets = tracing::subscriber::with_default(subscriber(log.clone(), Some("error")), || {
        private_sets(&scene.config, &networks, open)
    });
    Outcome {
        served: sets
            .map(|sets| sets.keys().map(|id| id.as_bytes().to_vec()).collect())
            .map_err(|error| chain_text(&error)),
        errors: log.text().lines().map(without_the_time).collect(),
    }
}

/// A line of the log from its level on.
fn without_the_time(line: &str) -> String {
    let at = line.find("ERROR").unwrap();
    line[at..].to_owned()
}

/// A node with the files of three networks in the folder `data`.
fn scene(data: &Path) -> Scene {
    Scene::in_folder(data, &THREE_NETWORKS)
}

fn folder_name(scene: &Scene, network: &str) -> String {
    let folder = scene.set_folder(network);
    folder.file_name().unwrap().to_str().unwrap().to_owned()
}

/// Garbage over every page but the first, which holds the header.
fn damage(file: &Path) {
    let mut bytes = fs::read(file).unwrap();
    bytes[4096..].fill(0xa5);
    fs::write(file, bytes).unwrap();
}

/// Which of the three is sound changes too: the order of the errors is that of
/// the configuration, whichever thread ends first.
#[test]
fn a_sound_a_damaged_and_a_missing_set_give_the_same_start_in_every_order() {
    for [sound, damaged, missing] in ORDERS {
        let data = tempfile::tempdir().unwrap();
        let scene = scene(data.path());
        damage(&scene.file(damaged));
        let lost = scene.set_folder(missing).join(INTRO_DB_FILE);
        fs::remove_file(&lost).unwrap();

        let first = opened_in(&scene, ORDERS[0], &[]);

        assert_eq!(first.served, Ok(BTreeSet::from([sound.into()])));
        let closed: Vec<_> = [ONE, TWO, THREE]
            .into_iter()
            .filter(|network| *network != sound)
            .collect();
        assert_eq!(first.errors.len(), closed.len(), "{:?}", first.errors);
        for (line, network) in first.errors.iter().zip(closed) {
            let file = if network == missing {
                lost.clone()
            } else {
                scene.file(network)
            };
            assert!(line.contains(&folder_name(&scene, network)), "{line}");
            assert!(line.contains(file.to_str().unwrap()), "{line}");
        }
        for order in &ORDERS[1..] {
            assert_eq!(opened_in(&scene, *order, &[]), first, "{order:?}");
        }
    }
}

/// The refusal of a store with two mailboxes in a share of one byte.
fn does_not_fit() -> SetError {
    let share = mailbox_byte_cap(1, 2, None, 1);
    SetError::Mailboxes(share.unwrap_err().into())
}

#[test]
fn mailboxes_that_do_not_fit_stop_the_start_in_every_order() {
    let data = tempfile::tempdir().unwrap();
    let scene = scene(data.path());
    damage(&scene.file(ONE));
    let too_many = folder_name(&scene, TWO);
    for order in ORDERS {
        let outcome = opened_in(&scene, order, &[TWO]);
        let refused = outcome.served.unwrap_err();
        assert!(refused.contains(&too_many), "{order:?}: {refused}");
        assert_eq!(outcome.errors.len(), 1, "{order:?}: {:?}", outcome.errors);
    }
}

#[test]
fn of_two_networks_that_do_not_fit_the_first_one_of_the_configuration_is_named() {
    let data = tempfile::tempdir().unwrap();
    let scene = scene(data.path());
    let first = folder_name(&scene, TWO);
    for order in ORDERS {
        let refused = opened_in(&scene, order, &[TWO, THREE]).served.unwrap_err();
        assert!(refused.contains(&first), "{order:?}: {refused}");
    }
}

/// A panic is a fault of the program, never a damaged file: the network does not pass as a closed
/// one beside the two that opened.
#[test]
fn a_panic_while_one_network_opens_is_the_panic_of_the_start_and_gives_no_set() {
    const PANIC: &str = "a fault while the stores open";
    let data = tempfile::tempdir().unwrap();
    let scene = scene(data.path());
    let root = files::root(&scene.config.data_dir).unwrap();
    let opening = opening(&scene, &root);
    let networks = scene.config.private_networks().unwrap();
    let networks: Vec<_> = networks.iter().collect();
    let open = |one: &Wanted<'_>| {
        if one.network.id() == &id(TWO) {
            panic_any(PANIC);
        }
        opening.private_set(one)
    };

    let start = AssertUnwindSafe(|| private_sets(&scene.config, &networks, open));
    let Err(panic) = catch_unwind(start) else {
        panic!("the start went on after the panic");
    };

    assert_eq!(panic.downcast_ref::<&str>(), Some(&PANIC));
}

/// The empty set is opened first, so a start that it stops has made no other
/// set.
#[test]
fn no_private_network_is_opened_before_the_empty_set() {
    let data = tempfile::tempdir().unwrap();
    let scene = scene(data.path());
    let sets = scene.config.data_dir.join(files::NETWORKS_FOLDER);
    fs::remove_file(sets.join(EMPTY_SET_FOLDER).join(MAILBOX_DB_FILE)).unwrap();
    fs::remove_dir_all(scene.set_folder(ONE)).unwrap();

    let networks = scene.config.private_networks().unwrap();
    let networks: Vec<_> = networks.iter().collect();
    let opened = open_networks(&scene.config, &scene.shared, &scene.public, &networks);

    assert!(matches!(opened, Err(NetworksError::EmptySet(_))));
    assert!(!scene.set_folder(ONE).exists());
}
