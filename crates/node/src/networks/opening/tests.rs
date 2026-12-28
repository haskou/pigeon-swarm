// SPDX-License-Identifier: AGPL-3.0-only
//! What the start of a node with full private networks costs (ADR 0039 section
//! 2.4): one network part by part, and the files of three for a node that is
//! started on them. Measurements and no checks: they print, and no time makes
//! them red.

use std::{fs, path::Path, process::Command, time::Instant};

use pigeon_crypto::node_keys::seal_network_key_for_tests;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{data_dir, key_files::NodeKeyFile, locked_memory::LockedBytes};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, params};
use tokio::sync::mpsc;

use super::*;
use crate::{
    config::operator_key,
    directory::test_support::{Account, Device},
    identity::test_node_identity,
    intro::wiring::INTRO_DB_FILE,
    networks::test_support::{ONE, Scene, THREE, THREE_NETWORKS, TWO, id},
    node::{Node, NodeEvent},
    records::MemberLimits,
};

/// The id of an account, its document, its list and its join, and their two formats.
type Row = (Vec<u8>, [Vec<u8>; 3], i64, i64);

/// Copies the one account of `file` until `count` accounts have its document
/// and its list, each under an id of its own. The copies are signed by nobody:
/// a start reads the stored rows and checks no signature. The ids come in no
/// order, as those of real accounts do, so the pages of the file lie as in the
/// file of a node that ran.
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
        let scattered = u64::try_from(number)
            .unwrap()
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        copy[..8].copy_from_slice(&scattered.to_be_bytes());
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
    // The rows lie in the file itself, as after a node that stopped.
    let whole = file.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    whole.unwrap();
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

/// Fills `network` of `scene` to the most accounts that a node takes, of 3
/// devices each.
fn fill(scene: &Scene, network: &str) {
    let devices = [1, 2, 3].map(Device::new);
    scene.bring_in_with(network, &Account::alice(), &devices.each_ref());
    copy_the_account(&mut scene.raw(network), MemberLimits::NODE.accounts);
}

/// Writes a key for each private network of `config` where a node reads it,
/// sealed under the operator key that this makes.
fn make_key_files(config: &Config) {
    let charter = NodeCharter::mint();
    operator_key::create(config, &charter).unwrap();
    let operator = operator_key::load(config, &charter).unwrap();
    for network in config.private_networks().unwrap() {
        let mut key = LockedBytes::<32>::zeroed();
        key.bytes_mut().fill(7);
        let sealed = seal_network_key_for_tests(&charter, &operator, network.id(), key).unwrap();
        let file = NodeKeyFile::Pnet(network.instance_name().clone()).file_name();
        let path = config.data_dir.join(file);
        fs::write(&path, sealed.as_bytes()).unwrap();
        assert!(data_dir::set_permission_bits(&path, 0o600).unwrap());
    }
}

/// Gives each device in `file` what it publishes for first messages, at the
/// caps of ADR 0014: a bundle of 1 913 bytes and 100 one-time prekeys. The
/// devices come in no order, and random bytes stand for the keys: a start
/// decodes none of these rows.
fn publish_for_every_device(file: &Connection) {
    file.execute_batch(
        "PRAGMA cache_size = -1800000;
         BEGIN;
         INSERT INTO device_bundles (account_id, device_id, writer_key, record)
             SELECT account_id, column1, randomblob(33), randomblob(1913)
             FROM admitted_identities, (VALUES (1), (2), (3)) ORDER BY random();
         INSERT INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
             SELECT account_id, device_id, writer_key, randomblob(32), 0
             FROM device_bundles ORDER BY random();
         WITH devices AS MATERIALIZED
             (SELECT account_id, device_id FROM prekey_pools ORDER BY random()),
             numbers (number) AS
             (SELECT 0 UNION ALL SELECT number + 1 FROM numbers WHERE number < 99)
         INSERT INTO one_time_prekeys (account_id, device_id, prekey_id, public_key)
             SELECT account_id, device_id, number * 167772 + abs(random() % 167772),
                 randomblob(33)
             FROM devices CROSS JOIN numbers;
         COMMIT;
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
}

/// Three networks of the most accounts in the folder that
/// `PIGEON_FULL_NETWORKS` names, each file with what `more` adds. They stay
/// there: `data` is the data directory and `operator.key` the operator key of a
/// node that is started on them with `--private-network
/// 6f6e65,74776f,7468726565`.
fn three_networks_that_stay(more: impl Fn(&Connection)) {
    let place = std::env::var_os("PIGEON_FULL_NETWORKS").expect("the folder to fill");
    let place = Path::new(&place);
    let (data, key) = (place.join("data"), place.join("operator.key"));
    data_dir::prepare(&data).unwrap();
    let key = key.to_str().unwrap();
    let scene = Scene::in_folder(
        &data,
        &[&THREE_NETWORKS[..], &["--operator-key-file", key]].concat(),
    );
    make_key_files(&scene.config);
    for network in [ONE, TWO, THREE] {
        fill(&scene, network);
        more(&scene.raw(network));
        let bytes = fs::metadata(scene.file(network)).unwrap().len();
        println!("{network}: {DIRECTORY_DB_FILE} has {bytes} bytes");
    }
}

#[ignore = "fills a folder for a measurement; run on demand in release"]
#[test]
fn three_networks_full_of_accounts() {
    three_networks_that_stay(|_| {});
}

#[ignore = "fills a folder for a measurement; run on demand in release"]
#[test]
fn three_networks_full_of_accounts_with_the_keys_of_their_devices() {
    three_networks_that_stay(publish_for_every_device);
}

#[ignore = "a measurement; run on demand in release"]
#[tokio::test]
async fn the_parts_of_the_start_of_a_full_network() {
    let scene = Scene::new();
    fill(&scene, ONE);

    let networks = scene.config.private_networks().unwrap();
    let network = networks.iter().find(|one| one.id() == &id(ONE)).unwrap();
    let name = network.instance_name().as_str();
    let root = files::root(&scene.config.data_dir).unwrap();
    let opening = Opening {
        config: &scene.config,
        shared: &scene.shared,
        public: &scene.public,
        root: &root,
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
