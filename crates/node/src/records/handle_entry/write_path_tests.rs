// SPDX-License-Identifier: AGPL-3.0-only
//! The handle table has one write function, and every write passes the one
//! guard of the write path.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::handle_entry::HandleKind;

use super::fixtures::{NOW, Node, alice, entry, network};
use super::publication::HandlePublication;
use super::{HandlePublish, HandlePublishOutcome};
use crate::records::write_path::Publication as _;

const SOURCES: [(&str, &str); 7] = [
    ("handle_entry.rs", include_str!("../handle_entry.rs")),
    ("limits.rs", include_str!("limits.rs")),
    ("publication.rs", include_str!("publication.rs")),
    ("rows.rs", include_str!("rows.rs")),
    ("schema.rs", include_str!("schema.rs")),
    ("sqlite.rs", include_str!("sqlite.rs")),
    ("write.rs", include_str!("write.rs")),
];

/// A statement that changes the table.
fn changes_the_table(line: &str) -> bool {
    [
        "INSERT INTO handle_records",
        "UPDATE handle_records",
        "DELETE FROM handle_records",
    ]
    .iter()
    .any(|statement| line.contains(statement))
}

#[test]
fn the_handle_table_has_one_write_function() {
    let writers: Vec<&str> = SOURCES
        .iter()
        .filter(|(_, text)| text.lines().any(changes_the_table))
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(writers, ["write.rs"]);
    let write = SOURCES[6].1;
    assert_eq!(write.matches("fn ").count(), 1, "one function in write.rs");
    assert!(write.contains("pub(super) fn apply("));
}

#[test]
fn only_the_publication_and_the_account_removal_call_the_write_function() {
    let callers: Vec<(&str, usize)> = SOURCES
        .iter()
        .map(|(name, text)| (*name, text.matches("write::apply(").count()))
        .filter(|(_, count)| *count > 0)
        .collect();
    assert_eq!(callers, [("publication.rs", 1), ("sqlite.rs", 2)]);
}

#[test]
fn the_handle_publication_is_the_one_publication_with_the_one_guard() {
    let implementations: usize = SOURCES
        .iter()
        .map(|(_, text)| text.matches("impl Publication for").count())
        .sum();
    assert_eq!(implementations, 1);
}

#[test]
fn the_guard_decides_again_on_what_other_writers_changed_after_the_decision() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let network = network();
    let request = HandlePublish {
        index_kind: IndexKind::Name,
        network_id: &network,
        index_key: record.name_key,
        record: &record.bytes,
    };
    let publication =
        HandlePublication::of(&node.store, &request, NOW).expect("passes steps 1 to 8");
    assert_eq!(publication.guard(&node.raw()).unwrap(), None);
    node.fill(IndexKind::Name, &record.name_key, 32, NOW);
    assert_eq!(
        publication.guard(&node.raw()).unwrap(),
        Some(HandlePublishOutcome::KeyFull)
    );
}
