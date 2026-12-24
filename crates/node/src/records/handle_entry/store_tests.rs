// SPDX-License-Identifier: AGPL-3.0-only
//! The refusal order and the limits of the handle store, one test per rule, on
//! a real `SQLite` file with real dual-signed records (spec 3.6.4).

use std::time::Duration;

use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::work_count;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};

use super::fixtures::{
    Entry, NETWORK, NOW, Node, alice, bob, config_reserving, default_config, entry, network,
};
use super::rows;
use super::{
    DEFAULT_RECORDS_PER_ACCOUNT, DEFAULT_SHARE_PERCENT, HandleConfig, HandlePublishOutcome,
    HandleRefusedStep, HandleSettings, HandleStore as _,
};
use crate::config::DEFAULT_MAX_TOTAL_BYTES;
use crate::records::fixtures::open_admission;
use pigeon_proto::directory::handle_limits::DEFAULT_RESERVED_HANDLE_NAMES;

const FULL: IndexKind = IndexKind::FullHandle;
const NAME: IndexKind = IndexKind::Name;
const LIFETIME: u64 = HANDLE_ENTRY_LIFETIME_SECONDS;

fn accepted(version: u64) -> HandlePublishOutcome {
    HandlePublishOutcome::Stored { version }
}

#[test]
fn the_debug_of_the_store_prints_only_its_name() {
    let node = Node::open(10);
    assert_eq!(format!("{:?}", node.store), "SqliteHandleStore { .. }");
}

#[test]
fn an_expired_row_is_found_only_when_one_is_older_than_the_cutoff() {
    let node = Node::open(10);
    let cutoff = rows::cutoff(NOW);
    assert!(!rows::has_expired(&node.raw(), cutoff).unwrap(), "no rows");
    node.fill(NAME, &[9; 32], 1, cutoff);
    assert!(
        !rows::has_expired(&node.raw(), cutoff).unwrap(),
        "a row at the cutoff is live"
    );
    node.fill(NAME, &[8; 32], 1, cutoff - 1);
    assert!(rows::has_expired(&node.raw(), cutoff).unwrap());
}

#[test]
fn the_two_indexes_of_one_key_hold_their_rows_apart() {
    let node = Node::open(10);
    let key = [7_u8; 32];
    node.fill(FULL, &key, 3, NOW);
    node.fill(NAME, &key, 2, NOW);
    let rows_of_kind = |code: i64| -> i64 {
        node.raw()
            .query_row(
                "SELECT count(*) FROM handle_records WHERE index_kind = ?1",
                [code],
                |row| row.get(0),
            )
            .expect("count")
    };
    assert_eq!(rows_of_kind(1), 3, "the full-handle index is kind 1");
    assert_eq!(rows_of_kind(2), 2, "the name index is kind 2");
}

#[test]
fn each_key_holds_and_serves_whole_the_record_that_is_signed_for_it() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_ne!(record.bytes(FULL), record.bytes(NAME));
    assert_eq!(node.publish(FULL, &record), accepted(1));
    assert_eq!(node.publish(NAME, &record), accepted(1));
    let by_full = node
        .store
        .lookup(&network(), &record.full_handle_key)
        .unwrap();
    let by_name = node
        .store
        .search(&network(), &record.name_key, None)
        .unwrap();
    assert_eq!(by_full.records, [record.bytes(FULL)]);
    assert_eq!(by_name.records, [record.bytes(NAME)]);
    assert_eq!(by_full.next_after, None);
    assert_eq!(node.rows_of(&alice()), 2);
}

#[test]
fn a_byte_equal_record_is_accepted_as_held() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 3, NOW);
    assert_eq!(node.publish(NAME, &record), accepted(3));
    assert_eq!(
        node.publish(NAME, &record),
        HandlePublishOutcome::AlreadyHeld { version: 3 }
    );
    assert_eq!(node.rows_of(&alice()), 1);
}

#[test]
fn a_lower_or_equal_version_is_stale_with_the_held_version() {
    let node = Node::open(10);
    let held = entry(&alice(), HandleKind::Entry, "alice", 5, NOW);
    assert_eq!(node.publish(NAME, &held), accepted(5));
    let older = entry(&alice(), HandleKind::Entry, "alice", 4, NOW + 1);
    let same_version = entry(&alice(), HandleKind::Entry, "alice", 5, NOW + 1);
    for record in [older, same_version] {
        assert_eq!(
            node.publish(NAME, &record),
            HandlePublishOutcome::Stale { current: 5 }
        );
    }
    let served = node.store.search(&network(), &held.name_key, None).unwrap();
    assert_eq!(served.records, [held.bytes(NAME)]);
}

#[test]
fn a_higher_version_with_an_older_published_at_is_refused() {
    let node = Node::open(10);
    let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &held), accepted(1));
    let backdated = entry(&alice(), HandleKind::Entry, "alice", 2, NOW - 10);
    assert_eq!(
        node.publish(NAME, &backdated),
        HandlePublishOutcome::Stale { current: 1 }
    );
}

#[test]
fn a_held_record_later_than_the_clock_plus_the_skew_does_not_make_a_lower_time_stale() {
    let years = 3 * 365 * 24 * 60 * 60;
    let node = Node::open(10);
    node.advance(Duration::from_secs(years));
    let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW + years);
    assert_eq!(node.publish(NAME, &held), accepted(1));
    // The clock of the node was wrong and is right again.
    node.clock.set_back(Duration::from_secs(years - 86_400));
    let lower = entry(&alice(), HandleKind::Entry, "alice", 2, NOW + 86_400);
    work_count::reset();
    assert_eq!(node.publish(NAME, &lower), accepted(2));
    let work = work_count::take();
    assert_eq!(work.classical_signature_checks, 1);
    assert_eq!(work.post_quantum_signature_checks, 1);
    let served = node.store.search(&network(), &held.name_key, None).unwrap();
    assert_eq!(served.records, [lower.bytes(NAME)]);
}

#[test]
fn a_withdrawal_replaces_the_entry_and_is_served_as_the_tombstone() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
    assert_eq!(node.publish(NAME, &record), accepted(1));
    assert_eq!(node.publish(NAME, &withdrawal), accepted(2));
    let served = node
        .store
        .search(&network(), &record.name_key, None)
        .unwrap();
    assert_eq!(served.records, [withdrawal.bytes(NAME)]);
    assert_eq!(node.rows_of(&alice()), 1);
}

#[test]
fn a_lost_tombstone_does_not_let_the_old_entry_come_back() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
    assert_eq!(node.publish(FULL, &record), accepted(1));
    assert_eq!(node.publish(FULL, &withdrawal), accepted(2));
    assert_eq!(
        node.publish(FULL, &record),
        HandlePublishOutcome::Stale { current: 2 }
    );
}

#[test]
fn a_record_under_the_hash_of_another_index_or_name_is_invalid_for_each_index() {
    let node = Node::open(10);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    let other = entry(&alice(), HandleKind::Entry, "alicia", 1, NOW);
    for (kind, key) in [
        (FULL, record.name_key),
        (NAME, record.full_handle_key),
        (FULL, other.full_handle_key),
        (NAME, other.name_key),
    ] {
        assert_eq!(
            node.publish_under(kind, key, record.bytes(kind)),
            HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey)
        );
    }
    assert_eq!(node.rows_of(&alice()), 0);
}

/// How many rows `table` holds.
fn rows_in(node: &Node, table: &str) -> i64 {
    node.raw()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count")
}

/// A record is public, so anyone can send it under the other key of the same name and account.
/// Each of the four copies is refused, and the node keeps nothing of it.
#[test]
fn a_copy_under_the_right_key_of_the_other_index_is_refused_and_leaves_nothing() {
    for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
        for (signed_for, sent_under) in [(FULL, NAME), (NAME, FULL)] {
            let node = Node::open(10);
            let record = entry(&alice(), kind, "alice", 1, NOW);
            work_count::reset();
            let outcome = node.publish_copy(signed_for, sent_under, &record);
            let work = work_count::take();
            assert_eq!(
                outcome,
                HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey),
                "{kind:?} for {signed_for:?} under {sent_under:?}"
            );
            assert_eq!(
                (
                    work.classical_signature_checks,
                    work.post_quantum_signature_checks
                ),
                (0, 0)
            );
            for table in [
                "handle_records",
                "handle_network_bytes",
                "admitted_identities",
            ] {
                assert_eq!(rows_in(&node, table), 0, "{table}");
            }
            // The control: the same bytes under their own key are taken and fill each table.
            assert_eq!(node.publish(signed_for, &record), accepted(1));
            for table in [
                "handle_records",
                "handle_network_bytes",
                "admitted_identities",
            ] {
                assert_eq!(rows_in(&node, table), 1, "{table}");
            }
        }
    }
}

/// The withdrawal of the name key has a higher version than the entry of the full handle, so only
/// the index it is signed for keeps it from taking the full handle back.
#[test]
fn a_copied_withdrawal_of_a_higher_version_leaves_the_held_entry_of_the_other_key() {
    for (held_under, signed_for) in [(FULL, NAME), (NAME, FULL)] {
        let node = Node::open(10);
        let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
        let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
        for kind in [FULL, NAME] {
            assert_eq!(node.publish(kind, &held), accepted(1));
        }
        assert_eq!(node.publish(signed_for, &withdrawal), accepted(2));

        let copied = node.publish_copy(signed_for, held_under, &withdrawal);

        let served = match held_under {
            FULL => node.store.lookup(&network(), &held.full_handle_key),
            NAME => node.store.search(&network(), &held.name_key, None),
        };
        assert_eq!(
            copied,
            HandlePublishOutcome::Refused(HandleRefusedStep::IndexKey),
            "sent under {held_under:?}"
        );
        assert_eq!(served.unwrap().records, [held.bytes(held_under)]);
        assert_eq!(node.rows_of(&alice()), 2);
    }
}

#[test]
fn a_full_handle_key_holds_eight_accounts_and_refuses_a_ninth_new_one() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(FULL, &record.full_handle_key, 8, NOW);
    assert_eq!(node.publish(FULL, &record), HandlePublishOutcome::KeyFull);
    assert_eq!(node.rows_of(&alice()), 0);
}

#[test]
fn an_account_in_a_full_full_handle_key_replaces_its_record() {
    let node = Node::open(100);
    let first = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(FULL, &first), accepted(1));
    node.fill(FULL, &first.full_handle_key, 7, NOW);
    let second = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
    assert_eq!(node.publish(FULL, &second), accepted(2));
}

#[test]
fn a_name_key_holds_thirty_two_accounts_and_refuses_a_thirty_third_new_one() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(NAME, &record.name_key, 32, NOW);
    assert_eq!(node.publish(NAME, &record), HandlePublishOutcome::KeyFull);
}

#[test]
fn tombstones_count_in_the_thirty_two_and_a_replacement_at_the_bound_is_taken() {
    let node = Node::open(100);
    let first = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &first), accepted(1));
    node.fill(NAME, &first.name_key, 31, NOW);
    let withdrawal = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
    assert_eq!(node.publish(NAME, &withdrawal), accepted(2));
    let newcomer = entry(&bob(), HandleKind::Withdrawal, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &newcomer), HandlePublishOutcome::KeyFull);
}

#[test]
fn the_account_bound_refuses_the_next_new_key_and_takes_a_replacement() {
    let node = Node::open(100);
    let bound = DEFAULT_RECORDS_PER_ACCOUNT;
    let held = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(NAME, &held), accepted(1));
    node.fill_account(&alice(), bound - 1, NOW);
    assert_eq!(node.rows_of(&alice()), i64::from(bound));
    let one_more = entry(&alice(), HandleKind::Entry, "alicia", 2, NOW);
    assert_eq!(
        node.publish(NAME, &one_more),
        HandlePublishOutcome::AccountCapReached
    );
    let replacement = entry(&alice(), HandleKind::Withdrawal, "alice", 2, NOW + 1);
    assert_eq!(node.publish(NAME, &replacement), accepted(2));
    assert_eq!(node.rows_of(&alice()), i64::from(bound));
}

#[test]
fn the_account_bound_is_per_account() {
    let node = Node::open(100);
    node.fill_account(&alice(), DEFAULT_RECORDS_PER_ACCOUNT, NOW);
    let other = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW);
    assert_eq!(node.publish(NAME, &other), accepted(1));
}

#[test]
fn a_record_older_than_ninety_days_is_not_served_and_frees_its_slot() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    node.fill(NAME, &record.name_key, 31, NOW);
    assert_eq!(node.publish(NAME, &record), accepted(1));
    node.advance(Duration::from_secs(LIFETIME - 1));
    assert_eq!(
        node.store
            .search(&network(), &record.name_key, None)
            .unwrap()
            .records
            .len(),
        8
    );
    node.advance(Duration::from_secs(2));
    let empty_page: Vec<Vec<u8>> = Vec::new();
    assert_eq!(
        node.store
            .search(&network(), &record.name_key, None)
            .unwrap()
            .records,
        empty_page
    );
    let fresh = entry(&bob(), HandleKind::Entry, "alice", 1, NOW + LIFETIME + 1);
    assert_eq!(node.publish(NAME, &fresh), accepted(1));
    let served = node
        .store
        .search(&network(), &record.name_key, None)
        .unwrap();
    assert_eq!(served.records, [fresh.bytes(NAME)]);
}

#[test]
fn a_put_deletes_expired_rows_a_bounded_number_at_a_time() {
    let node = Node::open(100);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW + LIFETIME + 1);
    node.fill(NAME, &record.name_key, 32, NOW);
    node.advance(Duration::from_secs(LIFETIME + 1));
    assert_eq!(node.publish(NAME, &record), accepted(1));
    let left: i64 = node
        .raw()
        .query_row("SELECT count(*) FROM handle_records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 1);
}

#[test]
fn published_at_five_minutes_ahead_is_taken_and_one_second_more_is_refused() {
    let node = Node::open(100);
    let at_the_edge = entry(&alice(), HandleKind::Entry, "alice", 1, NOW + 300);
    assert_eq!(node.publish(NAME, &at_the_edge), accepted(1));
    let past_it = entry(&bob(), HandleKind::Entry, "bobby", 1, NOW + 301);
    assert_eq!(
        node.publish(NAME, &past_it),
        HandlePublishOutcome::Refused(HandleRefusedStep::Time)
    );
}

#[test]
fn an_expired_record_is_refused_at_the_door() {
    let node = Node::open(100);
    let old = entry(&alice(), HandleKind::Entry, "alice", 1, NOW - LIFETIME - 1);
    assert_eq!(
        node.publish(NAME, &old),
        HandlePublishOutcome::Refused(HandleRefusedStep::Time)
    );
}

#[test]
fn a_page_holds_eight_records_and_the_cursor_continues_after_the_last() {
    let node = Node::open(100);
    let key = entry(&alice(), HandleKind::Entry, "alice", 1, NOW).name_key;
    node.fill(NAME, &key, 20, NOW);
    let first = node.store.search(&network(), &key, None).unwrap();
    assert_eq!(first.records.len(), 8);
    assert_eq!(first.next_after, Some([8; 32]));
    let second = node
        .store
        .search(&network(), &key, first.next_after.as_ref())
        .unwrap();
    assert_eq!(second.records.len(), 8);
    assert_eq!(second.next_after, Some([16; 32]));
    let third = node
        .store
        .search(&network(), &key, second.next_after.as_ref())
        .unwrap();
    assert_eq!(third.records.len(), 4);
    assert_eq!(third.next_after, None);
}

#[test]
fn a_page_of_exactly_eight_has_no_cursor() {
    let node = Node::open(100);
    let key = entry(&alice(), HandleKind::Entry, "alice", 1, NOW).name_key;
    node.fill(NAME, &key, 8, NOW);
    let page = node.store.search(&network(), &key, None).unwrap();
    assert_eq!(page.records.len(), 8);
    assert_eq!(page.next_after, None);
}

#[test]
fn a_rename_leaves_the_tombstone_under_the_old_keys_and_the_entry_under_the_new() {
    let node = Node::open(100);
    let account = alice();
    let old = entry(&account, HandleKind::Entry, "alice", 1, NOW);
    for kind in [FULL, NAME] {
        assert_eq!(node.publish(kind, &old), accepted(1));
    }
    node.advance(Duration::from_hours(24));
    let at = NOW + 86_400;
    let withdrawal = entry(&account, HandleKind::Withdrawal, "alice", 2, at);
    let renamed = entry(&account, HandleKind::Entry, "alicia", 3, at);
    for kind in [FULL, NAME] {
        assert_eq!(node.publish(kind, &withdrawal), accepted(2));
        assert_eq!(node.publish(kind, &renamed), accepted(3));
    }
    let old_name = node.store.search(&network(), &old.name_key, None).unwrap();
    let new_name = node
        .store
        .search(&network(), &renamed.name_key, None)
        .unwrap();
    assert_eq!(old_name.records, [withdrawal.bytes(NAME)]);
    assert_eq!(new_name.records, [renamed.bytes(NAME)]);
    assert_eq!(node.rows_of(&account), 4);
}

#[test]
fn a_read_says_how_many_accounts_the_node_holds_under_the_key() {
    let config = HandleConfig::new(
        HandleSettings {
            max_clock_skew_secs: 300,
            full_handle_key_accounts: 4,
            name_key_accounts: 3,
            records_per_account: 192,
            share_percent: DEFAULT_SHARE_PERCENT,
        },
        DEFAULT_MAX_TOTAL_BYTES,
        DEFAULT_RESERVED_HANDLE_NAMES,
    )
    .expect("a lowered cap is in range");
    let node = Node::with(open_admission(10, &["net"]), config);
    let record = entry(&alice(), HandleKind::Entry, "alice", 1, NOW);
    assert_eq!(node.publish(FULL, &record), accepted(1));
    let by_full = node
        .store
        .lookup(&network(), &record.full_handle_key)
        .unwrap();
    assert_eq!(by_full.key_capacity, 4, "a full-handle key");
    let by_name = node
        .store
        .search(&network(), &record.name_key, None)
        .unwrap();
    assert_eq!(by_name.key_capacity, 3, "a name key");
}

const RESERVED: HandlePublishOutcome = HandlePublishOutcome::Refused(HandleRefusedStep::Name);

/// A kind, a version and a time: one record of Alice under the name `alice`.
type Alices = (HandleKind, u64, u64);

fn of_alice((kind, version, at): Alices) -> Entry {
    entry(&alice(), kind, "alice", version, at)
}

/// `node` after its owner reserved the name `alice`.
fn reserving_alice(node: Node) -> Node {
    node.restarted(open_admission(10, &["net"]), config_reserving(&["alice"]))
}

/// A node that took `held` for the index `kind` and reserved the name after it.
fn reserved_over(kind: IndexKind, held: Alices) -> (Node, Entry) {
    let node = Node::open(10);
    let record = of_alice(held);
    assert_eq!(node.publish(kind, &record), accepted(held.1));
    (reserving_alice(node), record)
}

/// Publishes `record` and returns the answer with the classical and the post-quantum signature
/// checks it cost.
fn answer_and_work(
    node: &Node,
    kind: IndexKind,
    record: &Entry,
) -> (HandlePublishOutcome, u32, u32) {
    work_count::reset();
    let outcome = node.publish(kind, record);
    let work = work_count::take();
    (
        outcome,
        work.classical_signature_checks,
        work.post_quantum_signature_checks,
    )
}

/// What a read of the key of `kind` of `record` serves.
fn served(node: &Node, kind: IndexKind, record: &Entry) -> Vec<Vec<u8>> {
    let page = match kind {
        FULL => node.store.lookup(&network(), &record.full_handle_key),
        NAME => node.store.search(&network(), &record.name_key, None),
    };
    page.unwrap().records
}

/// The records of the whole table, expired ones included.
fn table(node: &Node) -> Vec<Vec<u8>> {
    let connection = node.raw();
    let mut statement = connection
        .prepare("SELECT record FROM handle_records ORDER BY index_kind, index_key, account_id")
        .unwrap();
    let records = statement.query_map([], |row| row.get(0)).unwrap();
    records.map(Result::unwrap).collect()
}

/// The rows of the table, the live accounts under the key and the bytes of the network.
fn sizes(node: &Node, kind: IndexKind, record: &Entry) -> (i64, usize, u64) {
    let connection = node.raw();
    let key = record.key(kind);
    let slot = rows::SlotKey {
        network_id: NETWORK,
        kind,
        index_key: &key,
    };
    (
        rows_in(node, "handle_records"),
        rows::live_under_key(&connection, &slot, rows::cutoff(NOW)).unwrap(),
        rows::network_bytes(&connection, NETWORK).unwrap(),
    )
}

#[test]
fn a_withdrawal_takes_back_an_entry_whose_name_was_reserved_later_in_the_same_row() {
    for kind in [FULL, NAME] {
        let (node, held) = reserved_over(kind, (HandleKind::Entry, 1, NOW));
        let before = sizes(&node, kind, &held);
        assert_eq!((before.0, before.1), (1, 1));
        let withdrawal = of_alice((HandleKind::Withdrawal, 2, NOW + 1));

        let first = answer_and_work(&node, kind, &withdrawal);
        let again = answer_and_work(&node, kind, &withdrawal);

        assert_eq!(first, (accepted(2), 1, 1), "{kind:?}");
        assert_eq!(
            again,
            (HandlePublishOutcome::AlreadyHeld { version: 2 }, 0, 0),
            "{kind:?}"
        );
        assert_eq!(sizes(&node, kind, &held), before, "{kind:?}");
        assert_eq!(served(&node, kind, &held), [withdrawal.bytes(kind)]);
    }
}

/// Under a reserved name nothing starts a new row, and nothing but a held entry is replaced.
#[test]
fn a_reserved_name_refuses_every_record_that_takes_no_held_entry_back() {
    use HandleKind::{Entry as E, Withdrawal as W};
    let lapsed = NOW + LIFETIME + 1;
    let cases: [(&str, Option<Alices>, Alices); 6] = [
        ("an entry, nothing held", None, (E, 1, NOW)),
        (
            "an entry, an entry held",
            Some((E, 1, NOW)),
            (E, 2, NOW + 1),
        ),
        ("a withdrawal, nothing held", None, (W, 1, NOW)),
        ("over an expired entry", Some((E, 1, NOW)), (W, 2, lapsed)),
        ("over a withdrawal", Some((W, 2, NOW)), (W, 3, NOW + 1)),
        ("older than a withdrawal", Some((W, 2, NOW)), (W, 1, NOW)),
    ];
    for kind in [FULL, NAME] {
        for (what, held, sent) in cases {
            let node = held.map_or_else(
                || reserving_alice(Node::open(10)),
                |held| reserved_over(kind, held).0,
            );
            node.advance(Duration::from_secs(sent.2 - NOW));
            let before = table(&node);

            let answer = answer_and_work(&node, kind, &of_alice(sent));

            assert_eq!(answer, (RESERVED, 0, 0), "{what}, {kind:?}");
            assert_eq!(table(&node), before, "{what}, {kind:?}");
        }
    }
}

#[test]
fn an_entry_that_the_node_holds_is_refused_again_once_its_name_is_reserved() {
    for kind in [FULL, NAME] {
        let (node, held) = reserved_over(kind, (HandleKind::Entry, 1, NOW));
        assert_eq!(answer_and_work(&node, kind, &held), (RESERVED, 0, 0));
        assert_eq!(served(&node, kind, &held), [held.bytes(kind)]);
    }
}

#[test]
fn a_withdrawal_under_a_reserved_name_that_is_not_newer_is_stale() {
    let stale = HandlePublishOutcome::Stale { current: 5 };
    for kind in [FULL, NAME] {
        for (version, at) in [(4, NOW + 1), (5, NOW + 1), (6, NOW - 10)] {
            let (node, held) = reserved_over(kind, (HandleKind::Entry, 5, NOW));

            let withdrawal = of_alice((HandleKind::Withdrawal, version, at));

            assert_eq!(
                answer_and_work(&node, kind, &withdrawal),
                (stale, 0, 0),
                "version {version} at {at}, {kind:?}"
            );
            assert_eq!(table(&node), [held.bytes(kind)]);
        }
    }
}

#[test]
fn a_withdrawal_with_the_right_time_takes_back_an_entry_dated_by_a_wrong_clock() {
    let years = 3 * 365 * 24 * 60 * 60;
    for kind in [FULL, NAME] {
        let node = Node::open(10);
        node.advance(Duration::from_secs(years));
        let held = of_alice((HandleKind::Entry, 1, NOW + years));
        assert_eq!(node.publish(kind, &held), accepted(1));
        // The clock of the node was wrong and is right again.
        node.clock.set_back(Duration::from_secs(years));
        let node = reserving_alice(node);
        let withdrawal = of_alice((HandleKind::Withdrawal, 2, NOW));

        assert_eq!(
            answer_and_work(&node, kind, &withdrawal),
            (accepted(2), 1, 1),
            "{kind:?}"
        );
        assert_eq!(table(&node), [withdrawal.bytes(kind)]);
    }
}

#[test]
fn an_old_entry_does_not_come_back_when_its_name_leaves_the_reserved_list() {
    for kind in [FULL, NAME] {
        let (node, old) = reserved_over(kind, (HandleKind::Entry, 1, NOW));
        let withdrawal = of_alice((HandleKind::Withdrawal, 2, NOW + 1));
        assert_eq!(node.publish(kind, &withdrawal), accepted(2), "{kind:?}");
        let node = node.restarted(open_admission(10, &["net"]), default_config());

        assert_eq!(
            node.publish(kind, &old),
            HandlePublishOutcome::Stale { current: 2 },
            "{kind:?}"
        );
        assert_eq!(served(&node, kind, &old), [withdrawal.bytes(kind)]);
    }
}
