// SPDX-License-Identifier: AGPL-3.0-only
//! The page caches of `SQLite` that the sets of stores of the private networks add
//! to the memory of a node (ADR 0021 section 2.14): how many connections a set holds,
//! and what as many connections with a full cache take.

use std::{collections::BTreeMap, fs};

use rusqlite::Connection;

use super::peak_resident_bytes;
use crate::{client_networks::support, common::intro_node::IntroNode};

/// The connections of one set: a writer and a reader for each of the five stores of the
/// directory, one to the mailboxes and one to the intro queues.
const CONNECTIONS_PER_SET: usize = 12;
/// The look for changed members of a private network, which keeps no page.
const WITHOUT_A_CACHE: usize = 1;
/// The sets beside the public one with 3 private networks: theirs and the empty one.
const SETS: usize = 4;
/// The cache of one connection at most: 2 000 KiB of pages, the default of `SQLite`, which
/// nobody changes, and what it keeps beside them.
const CACHE: usize = 2_100 << 10;

/// The open database files of this process under `networks/`, by folder. Each connection
/// opens its database once; the log of one that has read nothing yet is not open.
fn connections(node: &IntroNode) -> BTreeMap<String, usize> {
    let root = node.data_dir().join("networks");
    let mut found = BTreeMap::new();
    for descriptor in fs::read_dir("/proc/self/fd").unwrap() {
        let Ok(path) = fs::read_link(descriptor.unwrap().path()) else {
            continue;
        };
        let Ok(inside) = path.strip_prefix(&root) else {
            continue;
        };
        let name = inside.file_name().unwrap().to_str().unwrap();
        if ["directory.db", "mailboxes.db", "intro.db"].contains(&name) {
            let folder = inside.parent().unwrap().to_str().unwrap().to_owned();
            *found.entry(folder).or_default() += 1;
        }
    }
    found
}

#[test]
fn a_set_of_stores_holds_twelve_connections_with_a_page_cache() {
    // Opened once: the record stores and the intro service of a set refer to each
    // other, so a set that this process opened before keeps its files to the end.
    let flags = support::flags();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let node = IntroNode::new(&flags).with_networks();
    let sets = connections(&node);
    // Two private networks and the empty set.
    assert_eq!(sets.len(), 3, "{sets:?}");
    assert!(
        sets.iter().all(|(set, count)| match set.as_str() {
            "none" => *count == CONNECTIONS_PER_SET,
            _ => *count == CONNECTIONS_PER_SET + WITHOUT_A_CACHE,
        }),
        "{sets:?}"
    );
}

#[ignore = "a measurement; run on demand in release"]
#[test]
fn rss_of_the_page_caches_of_four_sets_stays_under_their_term() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("full.db");
    let made = Connection::open(&path).unwrap();
    // 8 MiB of small rows: four caches full.
    made.execute_batch(
        "CREATE TABLE rows (text BLOB);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 16384)
         INSERT INTO rows SELECT randomblob(480) FROM n;",
    )
    .unwrap();
    drop(made);
    let connections = SETS * CONNECTIONS_PER_SET;
    let before = peak_resident_bytes(std::process::id());
    let open: Vec<_> = (0..connections)
        .map(|_| {
            let reader = Connection::open(&path).unwrap();
            let read: i64 = reader
                .query_row("SELECT sum(length(hex(text))) FROM rows", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(read, 16_384 * 960);
            reader
        })
        .collect();
    let held = peak_resident_bytes(std::process::id()) - before;
    println!(
        "{} connections with a full page cache hold {} KiB, {} KiB each; the term is {} MiB",
        open.len(),
        held >> 10,
        (held / open.len()) >> 10,
        (connections * CACHE) >> 20
    );
    assert!(held > connections * CACHE / 2, "the caches were not full");
    // The lines of the cache cost a little beside their pages.
    assert!(held < connections * CACHE * 5 / 4);
}
