// SPDX-License-Identifier: AGPL-3.0-only
//! Accounts that hold handle records are identities of the node: they count
//! against `max_identities`, and a node at its limit takes no handle record of a
//! new account.

use std::time::Duration;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::mothers::Account;
use pigeon_crypto::work_count;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};

use super::fixtures::{NETWORK, NOW, Node, alice, bob, default_config, entry, share_floor_config};
use super::outcome::not_admitted as refused;
use super::{DEFAULT_RECORDS_PER_ACCOUNT, HandleConfig, HandlePublishOutcome, HandleRefusedStep};
use crate::records::fixtures::{closed_serving, open_admission};
use crate::records::identity_doc::{AdmissionRefusal, IdentityAdmission, IdentityDocStore as _};
use crate::records::versioned::RecordPublishOutcome;

const NAME: IndexKind = IndexKind::Name;
const LIFETIME: u64 = HANDLE_ENTRY_LIFETIME_SECONDS;

#[test]
fn a_node_at_its_identity_limit_refuses_a_handle_record_of_a_new_account_before_any_signature() {
    let node = Node::open(1);
    assert!(matches!(
        node.publish(NAME, &entry(&alice(), HandleKind::Entry, "alice", 1, NOW)),
        HandlePublishOutcome::Stored { .. }
    ));
    let newcomer = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    work_count::reset();
    let outcome = node.publish(NAME, &newcomer);
    let work = work_count::take();
    assert_eq!(outcome, refused(AdmissionRefusal::QuotaExceeded));
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
    assert_eq!(node.rows_of(&bob()), 0);
}

#[test]
fn an_account_that_holds_a_place_adds_records_at_the_limit() {
    let node = Node::open(1);
    for (version, name) in [(1, "alice"), (1, "alicia")] {
        let record = entry(&alice(), HandleKind::Entry, name, version, NOW);
        assert!(matches!(
            node.publish(NAME, &record),
            HandlePublishOutcome::Stored { .. }
        ));
    }
    assert_eq!(node.rows_of(&alice()), 2);
}

#[test]
fn an_account_with_an_identity_doc_is_known_and_is_taken_at_the_limit() {
    let node = Node::open(1);
    let docs = node.docs();
    assert!(matches!(
        docs.publish_from_client(&bob().doc(1, &["net"])).unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
    let record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let newcomer = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &newcomer),
        refused(AdmissionRefusal::QuotaExceeded)
    );
}

#[test]
fn the_first_identity_doc_of_an_account_with_records_is_not_counted_twice() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let docs = node.docs();
    assert!(matches!(
        docs.publish_from_client(&alice().doc(1, &["net"])).unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
}

#[test]
fn removing_the_account_frees_its_place_and_its_records() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    let docs = node.docs();
    assert!(!docs.remove_account(&alice().account_id_bytes()).unwrap());
    assert_eq!(node.rows_of(&alice()), 0);
    let other = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &other),
        HandlePublishOutcome::Stored { .. }
    ));
}

#[test]
fn the_place_of_an_account_whose_records_all_expired_is_freed_when_the_limit_is_hit() {
    let node = Node::open(1);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert!(matches!(
        node.publish(NAME, &record),
        HandlePublishOutcome::Stored { .. }
    ));
    node.advance(Duration::from_secs(LIFETIME + 1));
    let other = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW + LIFETIME + 1);
    assert!(matches!(
        node.publish(NAME, &other),
        HandlePublishOutcome::Stored { .. }
    ));
    assert_eq!(node.rows_of(&alice()), 0);
}

#[test]
fn a_closed_node_takes_no_handle_record_of_a_new_account() {
    let node = Node::with(IdentityAdmission::Closed, default_config());
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        refused(AdmissionRefusal::RegistrationClosed)
    );
}

#[test]
fn a_node_that_does_not_serve_the_network_takes_no_record_of_it() {
    let node = Node::with(open_admission(10, &["elsewhere"]), default_config());
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(
        node.publish(NAME, &record),
        refused(AdmissionRefusal::NetworkNotListed)
    );
}

const FULL: IndexKind = IndexKind::FullHandle;
const NOT_ADMITTED: HandlePublishOutcome =
    HandlePublishOutcome::Refused(HandleRefusedStep::NotAdmitted);

/// What gave an account its place on a node.
#[derive(Clone, Copy, Debug)]
enum PlaceBy {
    Document,
    Username,
}

/// An open node with one place, which Alice took.
fn where_alice_holds_a_place(by: PlaceBy) -> Node {
    let node = Node::open(1);
    match by {
        PlaceBy::Document => {
            let outcome = node
                .docs()
                .publish_from_client(&alice().doc(1, &["net"]))
                .unwrap();
            assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
        }
        PlaceBy::Username => {
            let record = entry(&alice(), HandleKind::Entry, "alicia", 1, NOW);
            assert_eq!(
                node.publish(FULL, &record),
                HandlePublishOutcome::Stored { version: 1 }
            );
        }
    }
    assert_eq!(places(&node), (1, 1));
    node
}

/// Gives Bob a document that came by replication: he is known and holds no place.
fn replicate_bob(node: &Node) {
    let outcome = node.docs().publish(&bob().doc(1, &["net"])).unwrap();
    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
}

/// The rows of the places and the counter that the limit reads.
fn places(node: &Node) -> (i64, i64) {
    node.raw()
        .query_row(
            "SELECT (SELECT count(*) FROM admitted_identities),
                    (SELECT admitted FROM admitted_identity_counter)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// How many rows of the network of the fixtures the two tables of the store hold.
fn rows_of_the_network(node: &Node) -> (i64, i64) {
    node.raw()
        .query_row(
            "SELECT (SELECT count(*) FROM handle_records WHERE network_id = ?1),
                    (SELECT count(*) FROM handle_network_bytes WHERE network_id = ?1)",
            [NETWORK],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// Asserts that a new entry of `account` is answered `answer` for both keys, with no signature
/// checked.
#[track_caller]
fn assert_refused(node: &Node, account: &Account, answer: HandlePublishOutcome, what: &str) {
    let record = entry(account, HandleKind::Entry, "newname", 1, NOW);
    for kind in [FULL, NAME] {
        work_count::reset();
        let outcome = node.publish(kind, &record);
        let work = work_count::take();
        assert_eq!(
            (
                outcome,
                work.classical_signature_checks,
                work.post_quantum_signature_checks
            ),
            (answer, 0, 0),
            "{what}, {kind:?}"
        );
    }
}

#[test]
fn a_closed_node_takes_a_new_key_of_an_account_that_holds_a_place() {
    for by in [PlaceBy::Document, PlaceBy::Username] {
        let node =
            where_alice_holds_a_place(by).restarted(closed_serving(&["net"]), default_config());
        let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
        for kind in [FULL, NAME] {
            assert_eq!(
                node.publish(kind, &record),
                HandlePublishOutcome::Stored { version: 1 },
                "{by:?}, {kind:?}"
            );
        }
        assert_eq!(places(&node), (1, 1), "{by:?}");
    }
}

#[test]
fn a_closed_node_refuses_an_account_with_no_place_or_with_a_replicated_document_only() {
    let node = where_alice_holds_a_place(PlaceBy::Document)
        .restarted(closed_serving(&["net"]), default_config());
    assert_refused(&node, &bob(), NOT_ADMITTED, "no place");
    replicate_bob(&node);
    assert_refused(&node, &bob(), NOT_ADMITTED, "a replicated document");
    assert_eq!((node.rows_of(&bob()), places(&node)), (0, (1, 1)));
}

#[test]
fn a_closed_node_keeps_nothing_of_a_network_it_does_not_serve() {
    let node = where_alice_holds_a_place(PlaceBy::Document)
        .restarted(closed_serving(&["elsewhere"]), default_config());
    assert_refused(&node, &alice(), NOT_ADMITTED, "a place");
    assert_refused(&node, &bob(), NOT_ADMITTED, "no place");
    replicate_bob(&node);
    assert_refused(&node, &bob(), NOT_ADMITTED, "a replicated document");
    assert_eq!(rows_of_the_network(&node), (0, 0));
}

#[test]
fn a_closed_node_that_serves_no_network_refuses_every_account() {
    for by in [PlaceBy::Document, PlaceBy::Username] {
        let node =
            where_alice_holds_a_place(by).restarted(IdentityAdmission::Closed, default_config());
        assert_refused(&node, &alice(), NOT_ADMITTED, "a place");
        assert_refused(&node, &bob(), NOT_ADMITTED, "no place");
        replicate_bob(&node);
        assert_refused(&node, &bob(), NOT_ADMITTED, "a replicated document");
    }
}

/// Alice holds a place on a closed node that serves the network, with `config`.
fn closed_for_alice(config: HandleConfig) -> Node {
    where_alice_holds_a_place(PlaceBy::Document).restarted(closed_serving(&["net"]), config)
}

#[test]
fn a_closed_node_refuses_an_account_that_holds_a_place_when_the_key_is_full() {
    let node = closed_for_alice(default_config());
    let keys = entry(&alice(), HandleKind::Entry, "newname", 1, NOW);
    node.fill(FULL, &keys.full_handle_key, 8, NOW);
    node.fill(NAME, &keys.name_key, 32, NOW);
    assert_refused(&node, &alice(), HandlePublishOutcome::KeyFull, "full keys");
}

#[test]
fn a_closed_node_refuses_an_account_that_holds_a_place_at_its_own_bound() {
    let node = closed_for_alice(default_config());
    node.fill_account(&alice(), DEFAULT_RECORDS_PER_ACCOUNT, NOW);
    let answer = HandlePublishOutcome::AccountCapReached;
    assert_refused(&node, &alice(), answer, "at the bound");
}

#[test]
fn a_closed_node_refuses_an_account_that_holds_a_place_when_the_share_is_used() {
    let node = closed_for_alice(share_floor_config());
    node.fill_bytes(NAME, &[9; 32], 184 * 7_646, NOW);
    let answer = HandlePublishOutcome::ShareFull;
    assert_refused(&node, &alice(), answer, "no share left");
}

#[test]
fn an_account_whose_only_record_expired_keeps_its_place_when_it_publishes_again() {
    let later = NOW + LIFETIME + 1;
    for name in ["alicia", "alice"] {
        let node = where_alice_holds_a_place(PlaceBy::Username);
        node.advance(Duration::from_secs(LIFETIME + 1));

        let again = entry(&alice(), HandleKind::Entry, name, 2, later);
        let newcomer = entry(&bob(), HandleKind::Entry, "bobby", 1, later);

        assert_eq!(
            node.publish(FULL, &again),
            HandlePublishOutcome::Stored { version: 2 }
        );
        assert_eq!(places(&node), (1, 1), "{name}");
        assert_eq!(
            node.publish(NAME, &newcomer),
            HandlePublishOutcome::IdentityLimitReached,
            "{name}"
        );
    }
}

#[test]
fn an_account_whose_only_record_expired_publishes_under_both_keys_of_a_closed_node() {
    let node = where_alice_holds_a_place(PlaceBy::Username)
        .restarted(closed_serving(&["net"]), default_config());
    node.advance(Duration::from_secs(LIFETIME + 1));
    let again = entry(&alice(), HandleKind::Entry, "alice", 2, NOW + LIFETIME + 1);
    for kind in [FULL, NAME] {
        assert_eq!(
            node.publish(kind, &again),
            HandlePublishOutcome::Stored { version: 2 },
            "{kind:?}"
        );
    }
    assert_eq!((node.rows_of(&alice()), places(&node)), (2, (1, 1)));
}

#[test]
fn an_account_whose_last_record_was_purged_is_unknown_to_a_closed_node() {
    let node = Node::open(2);
    let of = |account: &Account, name: &str, at| entry(account, HandleKind::Entry, name, 1, at);
    let half = NOW + LIFETIME / 2;
    let later = NOW + LIFETIME + 1;
    let stored = HandlePublishOutcome::Stored { version: 1 };
    assert_eq!(node.publish(NAME, &of(&alice(), "alice", NOW)), stored);
    node.advance(Duration::from_secs(half - NOW));
    assert_eq!(node.publish(NAME, &of(&bob(), "bobby", half)), stored);
    let node = node.restarted(closed_serving(&["net"]), default_config());
    node.advance(Duration::from_secs(later - half));

    // Bob's new record deletes the expired ones, and the place of Alice goes with her last one.
    assert_eq!(node.publish(NAME, &of(&bob(), "robert", later)), stored);

    assert_eq!((node.rows_of(&alice()), places(&node)), (0, (1, 1)));
    let again = of(&alice(), "alice", later);
    assert_eq!(node.publish(NAME, &again), NOT_ADMITTED);
}

#[test]
fn an_account_with_a_replicated_document_takes_no_place_by_a_record() {
    let node = Node::open(1);
    replicate_bob(&node);
    let record = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    for kind in [FULL, NAME] {
        assert_eq!(
            node.publish(kind, &record),
            HandlePublishOutcome::Stored { version: 1 }
        );
    }
    assert_eq!(places(&node), (0, 0));
}
