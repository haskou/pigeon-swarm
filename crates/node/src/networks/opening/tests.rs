// SPDX-License-Identifier: AGPL-3.0-only
//! What the start of a node with one full private network costs, part by part (ADR 0039
//! section 2.4). A measurement and no check: it prints, and no time makes it red.

use std::{fs, path::Path, process::Command, time::Instant};

use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, params};
use tokio::sync::mpsc;

use super::*;
use crate::{
    directory::test_support::{Account, Device},
    identity::test_node_identity,
    intro::wiring::INTRO_DB_FILE,
    networks::test_support::{ONE, Scene, id},
    node::{Node, NodeEvent},
    records::MemberLimits,
};

/// The id of an account, its document, its list and its join, and their two formats.
type Row = (Vec<u8>, [Vec<u8>; 3], i64, i64);

/// Copies the one account of `file` until `count` accounts have its document and its
/// list, each under an id of its own. The copies are signed by nobody: a start reads the
/// stored rows and checks no signature.
fn copy_the_account(file: &mut Connection, count: usize) {
    let row = "SELECT i.account_id, i.record, l.record, l.join_state, i.format, l.format
               FROM identity_docs i JOIN device_lists l USING (account_id)";
    let (id, blobs, doc, list): Row = file
        .query_row(row, [], |row| {
            let blobs = [row.get(1)?, row.get(2)?, row.get(3)?];
            Ok((row.get(0)?, blobs, row.get(4)?, row.get(5)?))
        })
        .unwrap();
    let transaction = file.transaction().unwrap();
    for number in 1..count {
        let mut copy = [0xff; ACCOUNT_ID_BYTES];
        copy[..8].copy_from_slice(&u64::try_from(number).unwrap().to_be_bytes());
        let [document, record, join] = blobs.each_ref().map(|blob| {
            let at = blob.windows(id.len()).position(|bytes| bytes == id);
            let mut blob = blob.clone();
            blob[at.unwrap()..][..copy.len()].copy_from_slice(&copy);
            blob
        });
        let place = "INSERT INTO admitted_identities (account_id) VALUES (?1)";
        transaction.execute(place, [copy.as_slice()]).unwrap();
        let sql = "INSERT INTO identity_docs (account_id, record, format) VALUES (?1, ?2, ?3)";
        let values = params![copy.as_slice(), document, doc];
        transaction.execute(sql, values).unwrap();
        let sql = "INSERT INTO device_lists (account_id, record, format, join_state)
                   VALUES (?1, ?2, ?3, ?4)";
        let values = params![copy.as_slice(), record, list, join];
        transaction.execute(sql, values).unwrap();
    }
    transaction.commit().unwrap();
}

/// The bytes that this process has read from the disk, and not from the page cache.
fn read_from_disk() -> u64 {
    let counters = fs::read_to_string("/proc/self/io").unwrap();
    let line = counters.lines().find(|line| line.starts_with("read_bytes"));
    line.and_then(|line| line.split_once(": "))
        .and_then(|(_, bytes)| bytes.parse().ok())
        .unwrap()
}

/// `work` done; prints how long it took and how many bytes it read from the disk.
fn timed<T>(what: &str, work: impl FnOnce() -> T) -> T {
    let (start, read) = (Instant::now(), read_from_disk());
    let done = work();
    let (took, read) = (start.elapsed(), read_from_disk() - read);
    println!("{what}: {took:.2?}, {read} bytes from the disk");
    done
}

/// Takes `file` out of the page cache, as it is after the machine started.
fn out_of_the_cache(file: &Path) {
    let of = format!("of={}", file.display());
    let dropped = Command::new("dd")
        .args([&of, "oflag=nocache", "conv=notrunc,fdatasync", "count=0"])
        .output()
        .unwrap();
    assert!(dropped.status.success(), "{dropped:?}");
}

#[ignore = "a measurement; run on demand in release"]
#[tokio::test]
async fn the_parts_of_the_start_of_a_full_network() {
    let scene = Scene::new();
    let devices = [1, 2, 3].map(Device::new);
    scene.bring_in_with(ONE, &Account::alice(), &devices.each_ref());
    copy_the_account(&mut scene.raw(ONE), MemberLimits::NODE.accounts);

    let networks = scene.config.private_networks().unwrap();
    let network = networks.iter().find(|one| one.id() == &id(ONE)).unwrap();
    let name = network.instance_name().as_str();
    let root = files::root(&scene.config.data_dir).unwrap();
    let opening = Opening {
        config: &scene.config,
        shared: &scene.shared,
        public: &scene.public,
        root: &root,
        tables: FreshTables::make().unwrap(),
    };
    let folder = root.join(name);
    let directory = folder.join(DIRECTORY_DB_FILE);
    for cold in [false, true] {
        println!("the files are taken out of the page cache first: {cold}");
        for file in [DIRECTORY_DB_FILE, MAILBOX_DB_FILE, INTRO_DB_FILE] {
            let path = folder.join(file);
            let bytes = fs::metadata(&path).unwrap().len();
            if cold {
                out_of_the_cache(&path);
            }
            let whole = timed(&format!("quick_check of {file}, {bytes} bytes"), || {
                let database = Connection::open(&path)?;
                database.query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))
            });
            assert_eq!(whole.unwrap(), "ok");
        }
        let mut limits = scene.config.private_limits(network).unwrap();
        for (what, members) in [("without", None), ("with", Some(MemberLimits::NODE))] {
            limits.members = members;
            let set = timed(&format!("open of the stores {what} the members"), || {
                opening.open(&folder, name, &limits)
            });
            drop(set.unwrap());
        }
        if cold {
            out_of_the_cache(&directory);
        }
        drop(timed("the whole of open_networks", || scene.open()));
    }

    let networks = scene.open();
    assert!(networks.served(&id(ONE)).is_some());
    let (identity, own) = test_node_identity();
    let (events, mut report) = mpsc::unbounded_channel();
    let start = Instant::now();
    let node = Node::with_identity(&scene.config, &identity, &own)
        .unwrap()
        .serving_networks(networks);
    tokio::spawn(node.run(std::future::pending::<()>(), events));
    while !matches!(report.recv().await.unwrap(), NodeEvent::Listening(_)) {}
    println!("from the open sets to the listener: {:?}", start.elapsed());
}
