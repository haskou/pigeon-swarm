// SPDX-License-Identifier: AGPL-3.0-only
//! Every write of the handle table passes the one guard of the write path.

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::handle_entry::HandleKind;

use super::fixtures::{NOW, Node, alice, entry, network};
use super::publication::HandlePublication;
use super::{HandlePublish, HandlePublishOutcome};
use crate::records::write_path::Publication as _;

#[test]
fn the_guard_decides_again_on_what_other_writers_changed_after_the_decision() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let network = network();
    let request = HandlePublish {
        index_kind: IndexKind::Name,
        network_id: &network,
        index_key: record.name_key,
        record: record.bytes(IndexKind::Name),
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
