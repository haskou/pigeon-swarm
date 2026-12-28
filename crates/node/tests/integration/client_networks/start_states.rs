// SPDX-License-Identifier: AGPL-3.0-only
//! What the node does at start with the files of its networks (ADR 0038 section
//! 2.5): a file that is not whole closes its network and nothing else, and no file
//! is ever made new beside others.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use pigeon_node::{
    directory::DIRECTORY_DB_FILE,
    intro::wiring::INTRO_DB_FILE,
    networks::{NETWORKS_FOLDER, NetworksError},
    store::MAILBOX_DB_FILE,
};
use pigeon_platform::{data_dir, error_chain::chain_text};
use rusqlite::Connection;

use super::support::{ONE, TWO, empty_folder, fill_account, flags, folder, id, node};
use crate::common::{
    intro_node::IntroNode,
    records::{Account, Device},
};

const FILES: [&str; 3] = [DIRECTORY_DB_FILE, MAILBOX_DB_FILE, INTRO_DB_FILE];

/// A folder of a test with fewer rights than its owner has. They come back when this ends, so
/// a test that fails leaves nothing that cannot be deleted.
struct Locked {
    /// Where the folder is, and where the node may have moved it.
    places: Vec<PathBuf>,
}

impl Locked {
    fn new(bits: u32, folder: &Path, moved: Option<&Path>) -> Self {
        // Made first: it also ends when the change itself fails.
        let places = [Some(folder), moved];
        let locked = Self {
            places: places.into_iter().flatten().map(Path::to_owned).collect(),
        };
        assert!(data_dir::set_permission_bits(folder, bits).unwrap());
        locked
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        for place in self.places.iter().filter(|place| place.exists()) {
            // A second panic would hide the first one.
            let _ = data_dir::set_permission_bits(place, 0o700);
        }
    }
}

/// The data directory of a node that stopped, with an account in each of its sets.
struct Stopped(tempfile::TempDir);

impl Stopped {
    fn filled() -> Self {
        let node = node();
        let (account, device) = (Account::alice(), Device::new(1));
        for network in ["public", ONE, TWO] {
            fill_account(&node, network, &account, &device);
        }
        Self::of(&node)
    }

    /// A copy of the database files of `node`, with the rows in the files
    /// themselves and not in the log beside one.
    fn of(node: &IntroNode) -> Self {
        let copy = Self(data_dir::private_tempdir().unwrap());
        let root = node.data_dir();
        data_dir::prepare(&copy.0.path().join(NETWORKS_FOLDER)).unwrap();
        for from in [
            root.to_owned(),
            folder(node, ONE),
            folder(node, TWO),
            empty_folder(node),
        ] {
            let to = copy.0.path().join(from.strip_prefix(root).unwrap());
            data_dir::prepare(&to).unwrap();
            for file in FILES {
                Connection::open(from.join(file))
                    .unwrap()
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                    .unwrap();
                fs::copy(from.join(file), to.join(file)).unwrap();
            }
        }
        copy
    }

    /// The node started again on a copy of these files, up to where it opens the
    /// sets beside the public one.
    fn restarted(&self) -> IntroNode {
        let copy = data_dir::private_tempdir().unwrap();
        copy_folder(self.0.path(), copy.path());
        let flags = flags();
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        IntroNode::in_dir(copy, &flags)
    }

    /// Gives `node`, a restarted one, new copies of the files of its sets beside the
    /// public one, for one more start of them.
    fn put_back(&self, node: &IntroNode) {
        let sets = node.data_dir().join(NETWORKS_FOLDER);
        fs::remove_dir_all(&sets).unwrap();
        copy_folder(&self.0.path().join(NETWORKS_FOLDER), &sets);
    }
}

fn copy_folder(from: &Path, to: &Path) {
    data_dir::prepare(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Every file in `folder` with its bytes. The index that `SQLite` shares between
/// the connections of a file, and an empty log, hold no data and do not count.
fn files(folder: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            // A file that the test itself made unreadable.
            let bytes = fs::read(entry.path()).unwrap_or_else(|_| b"unreadable".to_vec());
            (name, bytes)
        })
        .filter(|(name, bytes)| {
            !(name.ends_with("-shm") || name.ends_with("-wal") && bytes.is_empty())
        })
        .collect()
}

/// The three database files of `folder` with their bytes. The log beside the
/// directory gets a page at every start, with no row in it.
fn databases(folder: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = files(folder);
    found.retain(|name, _| FILES.contains(&name.as_str()));
    found
}

/// The names of the files that are not the same in `before` and `after`.
fn changed(
    before: &[BTreeMap<String, Vec<u8>>],
    after: &[BTreeMap<String, Vec<u8>>],
) -> Vec<String> {
    let names = |sets: &[BTreeMap<String, Vec<u8>>]| -> Vec<(usize, String)> {
        let named = sets.iter().enumerate();
        named
            .flat_map(|(set, files)| files.keys().map(move |name| (set, name.clone())))
            .collect()
    };
    let mut all = [names(before), names(after)].concat();
    all.sort_unstable();
    all.dedup();
    all.into_iter()
        .filter(|(set, name)| before[*set].get(name) != after[*set].get(name))
        .map(|(set, name)| format!("{set}/{name}"))
        .collect()
}

/// Whether `node` serves [`ONE`] and [`TWO`] after a start.
fn serves(node: &IntroNode) -> [bool; 2] {
    let networks = node.open_networks().unwrap();
    [ONE, TWO].map(|network| networks.served(&id(network)).is_some())
}

#[test]
fn a_first_start_makes_every_set_whole_and_a_second_one_changes_no_file() {
    let node = Stopped::of(&node()).restarted();
    let folders = [folder(&node, ONE), folder(&node, TWO), empty_folder(&node)];
    let before = folders.clone().map(|folder| files(&folder));
    assert!(before.iter().all(|made| made.len() == FILES.len()));
    assert_eq!(serves(&node), [true, true]);
    let after = folders.map(|folder| databases(&folder));
    assert_eq!(changed(&before, &after), [""; 0]);
}

/// What a test does to one file of a set.
type Harm = fn(&Path);

/// One row for each way a file can be wrong. Only the network of the file is
/// closed; its files stay as they were found, and so do those of the others.
#[test]
fn a_file_that_is_not_whole_closes_its_network_only_and_is_never_made_new() {
    let harms: [(&str, Harm); 7] = [
        ("missing", |file| fs::remove_file(file).unwrap()),
        ("a folder", |file| {
            fs::remove_file(file).unwrap();
            fs::create_dir(file).unwrap();
        }),
        ("unreadable", |file| {
            data_dir::set_permission_bits(file, 0o000).unwrap();
        }),
        ("empty", |file| fs::write(file, b"").unwrap()),
        ("not a database", |file| {
            fs::write(file, b"this is not a database").unwrap();
        }),
        ("damaged", |file| {
            // Garbage over every page but the first, which holds the header.
            let mut bytes = fs::read(file).unwrap();
            assert!(bytes.len() > 8192, "more than one page");
            bytes[4096..].fill(0xa5);
            fs::write(file, bytes).unwrap();
        }),
        ("other tables", |file| {
            Connection::open(file)
                .unwrap()
                .execute_batch("CREATE TABLE unknown (one INTEGER)")
                .unwrap();
        }),
    ];
    let stopped = Stopped::filled();
    let node = stopped.restarted();
    assert_eq!(serves(&node), [true, true]);
    for (harm, apply) in harms {
        for file in FILES {
            stopped.put_back(&node);
            apply(&folder(&node, ONE).join(file));
            // A log that a stop left, whose rows must outlive the refused start.
            let log = folder(&node, ONE).join(format!("{DIRECTORY_DB_FILE}-wal"));
            fs::write(log, b"rows").unwrap();
            let found = || {
                [
                    files(&folder(&node, ONE)),
                    databases(node.data_dir()),
                    databases(&folder(&node, TWO)),
                    databases(&empty_folder(&node)),
                ]
            };
            let before = found();

            assert_eq!(serves(&node), [false, true], "{harm} {file}");

            assert_eq!(changed(&before, &found()), [""; 0], "{harm} {file}");
        }
    }
}

#[test]
fn a_folder_with_no_file_in_it_is_not_a_new_network() {
    let node = Stopped::filled().restarted();
    for file in FILES {
        fs::remove_file(folder(&node, ONE).join(file)).unwrap();
    }
    assert_eq!(serves(&node), [false, true]);
    assert_eq!(files(&folder(&node, ONE)), BTreeMap::new());
}

#[test]
fn a_folder_that_a_stopped_start_left_half_made_is_made_again() {
    let node = Stopped::filled().restarted();
    let whole = folder(&node, ONE);
    let name = whole.file_name().unwrap().to_str().unwrap();
    let half = whole.with_file_name(format!(".new-{name}"));
    fs::rename(&whole, &half).unwrap();
    fs::write(half.join(INTRO_DB_FILE), b"half").unwrap();

    assert_eq!(serves(&node), [true, true]);

    assert!(!half.exists());
    assert_eq!(databases(&whole).len(), FILES.len());
}

/// A file that stays of such a folder would be part of the new set.
#[test]
fn a_half_made_folder_that_cannot_be_taken_away_closes_its_network() {
    let node = Stopped::filled().restarted();
    let whole = folder(&node, ONE);
    let name = whole.file_name().unwrap().to_str().unwrap();
    let half = whole.with_file_name(format!(".new-{name}"));
    fs::rename(&whole, &half).unwrap();
    let kept = half.join("kept");
    copy_folder(&folder(&node, TWO), &kept);

    let locked = Locked::new(0o500, &kept, Some(&whole.join("kept")));
    assert_eq!(serves(&node), [false, true]);
    assert!(!whole.exists());
    drop(locked);

    assert_eq!(serves(&node), [true, true]);
}

#[test]
fn an_empty_set_that_is_not_empty_or_not_whole_stops_the_start() {
    let refusal = |node: &IntroNode| match node.open_networks() {
        Ok(_) => panic!("the node starts"),
        Err(error) => chain_text(&error),
    };
    let stopped = Stopped::filled();
    let node = stopped.restarted();
    for (file, row) in [
        (
            DIRECTORY_DB_FILE,
            "INSERT INTO admitted_identities VALUES (zeroblob(32))",
        ),
        (
            MAILBOX_DB_FILE,
            "INSERT INTO admission_tokens (hash, expires_at_ms) VALUES (zeroblob(32), 1)",
        ),
        (
            INTRO_DB_FILE,
            "INSERT INTO intro_blobs (queue_key, linking, stored_at, blob)
             VALUES (zeroblob(32), 0, 1, x'01')",
        ),
    ] {
        stopped.put_back(&node);
        let path = empty_folder(&node).join(file);
        Connection::open(&path).unwrap().execute(row, []).unwrap();
        let refused = refusal(&node);
        assert!(refused.contains("must be empty"), "{file}: {refused}");

        stopped.put_back(&node);
        fs::remove_file(empty_folder(&node).join(file)).unwrap();
        let refused = refusal(&node);
        assert!(refused.contains("is missing"), "{file}: {refused}");
    }
}

/// Without its entry on the disk, a power cut could take the folder of the sets away with
/// every version floor in it. What the disk then holds no test can see; here the entry
/// cannot be written, because the node may not open its data directory.
#[test]
fn no_set_is_made_before_the_folder_of_the_sets_is_on_the_disk() {
    let node = Stopped::filled().restarted();
    fs::remove_dir_all(node.data_dir().join(NETWORKS_FOLDER)).unwrap();

    let locked = Locked::new(0o300, node.data_dir(), None);
    let refused = node.open_networks().map(drop);
    drop(locked);

    assert!(
        matches!(refused, Err(NetworksError::Root(_))),
        "{refused:?}"
    );
    let made = fs::read_dir(node.data_dir().join(NETWORKS_FOLDER)).unwrap();
    assert_eq!(made.count(), 0);
    assert!(node.open_networks().is_ok());
}
