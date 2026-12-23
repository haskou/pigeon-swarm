// SPDX-License-Identifier: AGPL-3.0-only
//! The byte counter of a network (`handle_network_bytes`): the share check reads
//! it by its key before any signature, so it must equal the bytes of the rows
//! after every kind of change, and a refusal for room must not outlive the
//! expired rows that take it.

use std::time::Duration;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};

use super::HandlePublishOutcome;
use super::fixtures::{NETWORK, NOW, Node, alice, entry, share_floor_config};
use crate::records::fixtures::open_admission;
use crate::records::identity_doc::IdentityDocStore as _;

const NAME: IndexKind = IndexKind::Name;
const LIFETIME: u64 = HANDLE_ENTRY_LIFETIME_SECONDS;
/// The share of `share_floor_config`.
const SHARE: usize = 184 * 7_646;

fn node() -> Node {
    Node::with(open_admission(10, &["net"]), share_floor_config())
}

/// The counter of the network of the fixtures, 0 when it has no row.
fn counted(node: &Node) -> i64 {
    node.raw()
        .query_row(
            "SELECT coalesce(sum(bytes), 0) FROM handle_network_bytes WHERE network_id = ?1",
            [NETWORK],
            |row| row.get(0),
        )
        .expect("counter")
}

/// The bytes of the rows themselves.
fn summed(node: &Node) -> i64 {
    node.raw()
        .query_row(
            "SELECT coalesce(sum(length(record)), 0) FROM handle_records WHERE network_id = ?1",
            [NETWORK],
            |row| row.get(0),
        )
        .expect("sum")
}

fn len(bytes: &[u8]) -> i64 {
    i64::try_from(bytes.len()).expect("fits")
}

#[test]
fn the_counter_equals_the_bytes_of_the_rows_after_a_new_record() {
    let node = node();
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(counted(&node), 0);
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
    assert_eq!(counted(&node), len(record.bytes(NAME)));
    assert_eq!(counted(&node), summed(&node));
}

#[test]
fn the_counter_equals_the_bytes_of_the_rows_after_a_replacement() {
    let node = node();
    let first = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let second = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW);
    assert_eq!(
        node.publish(NAME, &first),
        HandlePublishOutcome::Stored { version: 1 }
    );
    assert_eq!(
        node.publish(NAME, &second),
        HandlePublishOutcome::Stored { version: 2 }
    );
    assert_eq!(
        counted(&node),
        len(second.bytes(NAME)),
        "the entry left the count"
    );
    assert_eq!(counted(&node), summed(&node));
}

#[test]
fn the_counter_equals_the_bytes_of_the_rows_after_a_purge() {
    let node = node();
    let old = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &old),
        HandlePublishOutcome::Stored { version: 1 }
    );
    node.advance(Duration::from_secs(LIFETIME + 1));
    // A record of another key purges the expired row in its own transaction.
    let fresh = entry(&alice(), HandleKind::Entry, "alicia", 2, NOW + LIFETIME + 1);
    assert_eq!(
        node.publish(NAME, &fresh),
        HandlePublishOutcome::Stored { version: 2 }
    );
    assert_eq!(counted(&node), len(fresh.bytes(NAME)));
    assert_eq!(counted(&node), summed(&node));
}

#[test]
fn the_counter_equals_the_bytes_of_the_rows_after_the_account_is_removed() {
    let node = node();
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
    node.docs()
        .remove_account(&alice().account_id_bytes())
        .unwrap();
    assert_eq!(summed(&node), 0);
    assert_eq!(counted(&node), 0);
}

#[test]
fn the_share_reads_the_counter_by_its_key_and_not_a_scan_of_the_records() {
    let node = node();
    let plan: Vec<String> = node
        .raw()
        .prepare("EXPLAIN QUERY PLAN SELECT bytes FROM handle_network_bytes WHERE network_id = ?1")
        .unwrap()
        .query_map([NETWORK], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .all(|step| step.contains("SEARCH") && step.contains("PRIMARY KEY")),
        "{plan:?}"
    );
}

#[test]
fn a_share_held_by_more_expired_rows_than_one_purge_takes_is_freed_for_a_new_key() {
    let node = node();
    // 64 rows are purged at a time, the oldest first: the 64 oldest hold one
    // byte each and the next 66 hold the share, so one purge frees nothing.
    let large = SHARE / 66 - 1;
    for index in 0..130_u8 {
        let size = if index < 64 { 1 } else { large };
        node.fill_bytes(NAME, &[index; 32], size, NOW + u64::from(index));
    }
    node.advance(Duration::from_secs(LIFETIME + 200));
    let record = entry(
        &alice(),
        HandleKind::Entry,
        "alice",
        1,
        NOW + LIFETIME + 200,
    );
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
    assert_eq!(counted(&node), summed(&node));
}

#[test]
fn a_publish_with_room_stores_and_leaves_the_expired_rows_beyond_its_own_purge() {
    let node = node();
    // A put purges 64 expired rows itself; the other six stay, and a publish that
    // was not refused for room must not purge them or decide again.
    for index in 0..70_u8 {
        node.fill_bytes(NAME, &[index; 32], 1, NOW + u64::from(index));
    }
    node.advance(Duration::from_secs(LIFETIME + 200));
    let record = entry(
        &alice(),
        HandleKind::Entry,
        "alice",
        1,
        NOW + LIFETIME + 200,
    );
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { version: 1 }
    );
    let rows: i64 = node
        .raw()
        .query_row("SELECT count(*) FROM handle_records", [], |row| row.get(0))
        .expect("count");
    assert_eq!(rows, 7, "the new record and the six rows past one purge");
    assert_eq!(counted(&node), summed(&node));
}
