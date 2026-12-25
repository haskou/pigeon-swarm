// SPDX-License-Identifier: AGPL-3.0-only
//! Every write of the handle table passes the one guard of the write path.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::handle_entry::HandleKind;

use super::fixtures::{NOW, Node, alice, default_config, entry, network};
use super::publication::HandlePublication;
use super::{HandlePublish, HandlePublishOutcome, HandleRefusedStep};
use crate::records::fixtures::closed_admission;
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::probe;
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

#[test]
fn a_place_lost_between_the_decision_and_the_lock_stores_nothing_on_a_closed_node() {
    let node = Node::open(1);
    let first = entry(&alice(), HandleKind::Entry, "alicia", 1, NOW);
    assert_eq!(
        node.publish(IndexKind::Name, &first),
        HandlePublishOutcome::Stored { version: 1 }
    );
    let node = node.restarted(closed_admission("net"), default_config());
    let docs = node.docs();
    let decided = Arc::new(AtomicBool::new(false));
    let _window = {
        let decided = Arc::clone(&decided);
        probe::install_after_decision(move || {
            decided.store(true, Ordering::Relaxed);
            let _ = docs.remove_account(&alice().account_id_bytes()).unwrap();
        })
    };

    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let outcome = node.publish(IndexKind::Name, &record);

    assert_eq!(
        (
            decided.load(Ordering::Relaxed),
            outcome,
            node.rows_of(&alice())
        ),
        (
            true,
            HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted),
            0
        ),
        "decided to store, then refused, and nothing kept"
    );
}
