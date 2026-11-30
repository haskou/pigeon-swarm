// SPDX-License-Identifier: AGPL-3.0-only
//! The confirm state of the `SQLite` store (ADR 0021 section 2.8) on real database
//! files: one transaction, the counters after the commit, retention keyed on the
//! signed `confirm_ts`, the eviction order and the byte cap, and what a restart
//! rebuilds. A confirm here is a [`VerifiedConfirm`] as the confirm check hands it
//! over after the signature verified; the check itself is tested in
//! `mailbox_v1/tests/confirm.rs`.

use std::{num::NonZeroU64, path::Path};

use pigeon_crypto::{mailbox_confirm_proof::confirm_digest, mailbox_write_proof::BlobDigest};
use pigeon_proto::mailbox_v1::MailboxBlobDigests;

use super::*;
use crate::{
    mailbox_v1::replay::{CONFIRM_REPAIR_HORIZON_MS, ReplayWindow},
    store::{
        MailboxStore as _, ProvenBlob, PutOutcome, PutRules, StoreLimits,
        tests::{id, proof_for, put},
    },
};

/// The node's time of the fixture, in milliseconds.
const NOW: u64 = 1_800_000_000_000;
/// `2 W` at the default window.
const TWO_WINDOWS: u64 = 600_000;
const HORIZON: u64 = CONFIRM_REPAIR_HORIZON_MS;

/// Two slots over 2 000 bytes, so every mailbox may hold 1 000 bytes: 25
/// entries of 40 bytes, or blobs, or a mix; at most 4 entries by count.
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 2_000,
    max_blobs_per_mailbox: 4,
    mailbox_slots: NonZeroU64::new(2),
};

/// The same, with room for 64 entries by count.
const WIDE_LIMITS: StoreLimits = StoreLimits {
    max_blobs_per_mailbox: 64,
    ..LIMITS
};

fn open_at(path: &Path, limits: StoreLimits) -> SqliteMailboxStore {
    SqliteMailboxStore::open(path, limits).unwrap()
}

/// A store in a fresh directory, which lives as long as the returned guard.
fn fresh(limits: StoreLimits) -> (tempfile::TempDir, SqliteMailboxStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = open_at(&dir.path().join("mailboxes.db"), limits);
    (dir, store)
}

/// The confirm list naming `blobs`, in the ascending order the type demands.
fn digests_of(blobs: &[&[u8]]) -> MailboxBlobDigests {
    let mut digests: Vec<_> = blobs
        .iter()
        .map(|blob| confirm_digest(&BlobDigest::of(blob)))
        .collect();
    digests.sort_unstable_by_key(|digest| *digest.as_bytes());
    MailboxBlobDigests::new(digests).unwrap()
}

/// Applies the confirm of `blobs` in `mailbox` signed at `confirm_ts`, at the
/// node's time `now`.
fn confirm_at(
    store: &SqliteMailboxStore,
    mailbox: &MailboxId,
    confirm_ts: u64,
    blobs: &[&[u8]],
    now: u64,
) -> Result<(), StoreError> {
    let digests = digests_of(blobs);
    store.apply(&VerifiedConfirm::new(
        mailbox,
        confirm_ts,
        &digests,
        ReplayWindow::default(),
        now,
    ))
}

fn confirm(store: &SqliteMailboxStore, mailbox: &MailboxId, confirm_ts: u64, blobs: &[&[u8]]) {
    confirm_at(store, mailbox, confirm_ts, blobs, NOW).unwrap();
}

/// The entries of the set of `mailbox`, oldest first, as digests.
fn entries(store: &SqliteMailboxStore, mailbox: &MailboxId) -> Vec<[u8; 32]> {
    let inner = lock(&store.inner);
    let mut statement = inner
        .conn
        .prepare(
            "SELECT digest FROM mailbox_confirmed WHERE mailbox_id = ?1
             ORDER BY confirm_ts_ms, seq",
        )
        .unwrap();
    statement
        .query_map([mailbox.as_bytes().as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })
        .unwrap()
        .map(|digest| <[u8; 32]>::try_from(digest.unwrap()).unwrap())
        .collect()
}

fn digest(blob: &[u8]) -> [u8; 32] {
    *BlobDigest::of(blob).as_bytes()
}

/// The bytes the store counts for `mailbox` in memory, and for the node.
fn counted(store: &SqliteMailboxStore, mailbox: &MailboxId) -> (u64, u64) {
    let inner = lock(&store.inner);
    (
        inner.mailbox_bytes.get(mailbox).copied().unwrap_or(0),
        inner.total_bytes,
    )
}

/// The bytes the database holds for `mailbox`: its blob lengths plus 40 per
/// entry, the formula of `open`.
fn recounted(store: &SqliteMailboxStore, mailbox: &MailboxId) -> u64 {
    let inner = lock(&store.inner);
    let (blobs, entries): (i64, i64) = inner
        .conn
        .query_row(
            "SELECT (SELECT COALESCE(SUM(len), 0) FROM blobs WHERE mailbox_id = ?1),
                    (SELECT COUNT(*) FROM mailbox_confirmed WHERE mailbox_id = ?1)",
            [mailbox.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    u64::try_from(blobs).unwrap() + u64::try_from(entries).unwrap() * CONFIRMED_ENTRY_BYTES
}

fn floor(store: &SqliteMailboxStore, mailbox: &MailboxId) -> u64 {
    store.floor_ms(mailbox).unwrap()
}

/// The eviction watermark of `mailbox`: 0 before the set evicted anything.
fn watermark(store: &SqliteMailboxStore, mailbox: &MailboxId) -> u64 {
    marks_in(&lock(&store.inner).conn, mailbox)
        .unwrap()
        .evicted_up_to_ms
}

/// Fills the set of `mailbox` to its cap of 4 with the blobs "1" to "4" and
/// evicts the oldest with a fifth, all of the time `NOW + 1`: the watermark is
/// `NOW + 1` and the set holds the blobs "2" to "5", in that insertion order.
fn evict_the_oldest_of_five(store: &SqliteMailboxStore, mailbox: &MailboxId) {
    for blob in [&b"1"[..], b"2", b"3", b"4", b"5"] {
        confirm(store, mailbox, NOW + 1, &[blob]);
    }
    assert_eq!(watermark(store, mailbox), NOW + 1);
    assert_eq!(entries(store, mailbox).len(), 4);
}

#[test]
fn a_confirm_deletes_the_named_blob_and_releases_its_bytes_in_one_transaction() {
    let (_dir, store) = fresh(LIMITS);
    assert_eq!(put(&store, &id(1), &[1; 100]), PutOutcome::Stored);
    assert_eq!(put(&store, &id(1), &[2; 30]), PutOutcome::Stored);
    assert_eq!(counted(&store, &id(1)), (130, 130));
    let begins = SqliteMailboxStore::immediate_begins_on_this_thread();

    confirm(&store, &id(1), NOW, &[&[1; 100]]);

    assert_eq!(
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        begins + 1,
        "the delete, the floor and the entry are one transaction"
    );
    assert_eq!(store.get(&id(1), 10, 10_000).unwrap(), vec![vec![2; 30]]);
    assert_eq!(entries(&store, &id(1)), vec![digest(&[1; 100])]);
    assert_eq!(floor(&store, &id(1)), NOW - TWO_WINDOWS);
    // 100 blob bytes released, 40 entry bytes charged, in both counters.
    assert_eq!(counted(&store, &id(1)), (70, 70));
    assert_eq!(recounted(&store, &id(1)), 70);
}

/// The trigger pattern of `sqlite_store_counts_nothing_for_a_put_whose_insert_failed`:
/// the insert of the entry fails after the delete ran, so the transaction rolls
/// back and nothing moved, even though the delete ran.
#[test]
fn a_failed_set_insert_rolls_back_the_delete_and_moves_no_counter() {
    let (_dir, store) = fresh(LIMITS);
    assert_eq!(put(&store, &id(1), &[1; 100]), PutOutcome::Stored);
    lock(&store.inner)
        .conn
        .execute_batch(
            "CREATE TRIGGER refuse_entry BEFORE INSERT ON mailbox_confirmed
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )
        .unwrap();

    assert!(matches!(
        confirm_at(&store, &id(1), NOW, &[&[1; 100]], NOW),
        Err(StoreError::Database(_))
    ));

    assert_eq!(
        store.blob_count(&id(1)).unwrap(),
        1,
        "the delete rolled back"
    );
    assert_eq!(floor(&store, &id(1)), 0, "the floor rolled back");
    assert_eq!(counted(&store, &id(1)), (100, 100));
    lock(&store.inner)
        .conn
        .execute_batch("DROP TRIGGER refuse_entry;")
        .unwrap();
    confirm(&store, &id(1), NOW, &[&[1; 100]]);
    assert_eq!(store.blob_count(&id(1)).unwrap(), 0);
    assert_eq!(counted(&store, &id(1)), (40, 40));
}

/// A lower `confirm_ts` never replaces a higher floor.
#[test]
fn the_floor_never_moves_down() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"a"]);
    assert_eq!(floor(&store, &id(1)), NOW - TWO_WINDOWS);
    // An older confirm (a replica's, or a reader with a slower clock) with a
    // new digest changes the set but not the floor.
    confirm(&store, &id(1), NOW - 60_000, &[b"b"]);
    assert_eq!(floor(&store, &id(1)), NOW - TWO_WINDOWS);
    assert_eq!(entries(&store, &id(1)).len(), 2);
    confirm(&store, &id(1), NOW + 1, &[b"c"]);
    assert_eq!(floor(&store, &id(1)), NOW + 1 - TWO_WINDOWS);
}

#[test]
fn the_floor_of_a_confirm_below_2w_saturates_at_zero_in_the_store() {
    let (_dir, store) = fresh(LIMITS);
    confirm_at(&store, &id(1), 5, &[b"a"], 5).unwrap();
    assert_eq!(floor(&store, &id(1)), 0);
    assert_eq!(entries(&store, &id(1)), vec![digest(b"a")]);
}

/// Retention is keyed on the signed `confirm_ts`, not the node's time at apply: a
/// confirm replayed after its entry was pruned is expired on arrival, so it
/// inserts nothing and no counter moves.
#[test]
fn a_confirm_replayed_after_pruning_inserts_nothing_and_moves_no_counter() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"old"]);
    let later = NOW + HORIZON;
    // Another confirm at the horizon prunes the old entry.
    confirm_at(&store, &id(1), later, &[b"new"], later).unwrap();
    assert_eq!(entries(&store, &id(1)), vec![digest(b"new")]);
    let before = counted(&store, &id(1));
    assert_eq!(before, (40, 40));

    confirm_at(&store, &id(1), NOW, &[b"old"], later).unwrap();

    assert_eq!(entries(&store, &id(1)), vec![digest(b"new")]);
    assert_eq!(counted(&store, &id(1)), before);
}

/// Eviction goes by time, not by `seq` alone: a late confirm with an
/// older `confirm_ts` arrives after a newer one, and the set full by count drops
/// the oldest by time, not the first inserted. A replay of the dropped confirm
/// drops it again.
#[test]
fn a_confirm_replayed_after_cap_eviction_leaves_the_newest_entries() {
    let (_dir, store) = fresh(LIMITS);
    let mailbox = id(1);
    confirm(&store, &mailbox, NOW - 1_000, &[b"newer"]);
    confirm(&store, &mailbox, NOW - 5_000, &[b"late and oldest"]);
    confirm(&store, &mailbox, NOW - 4_000, &[b"second oldest"]);
    confirm(&store, &mailbox, NOW - 3_000, &[b"third oldest"]);
    assert_eq!(entries(&store, &mailbox).len(), 4, "the cap by count");

    confirm(&store, &mailbox, NOW, &[b"newest"]);

    let kept = vec![
        digest(b"second oldest"),
        digest(b"third oldest"),
        digest(b"newer"),
        digest(b"newest"),
    ];
    assert_eq!(entries(&store, &mailbox), kept);
    confirm(&store, &mailbox, NOW - 5_000, &[b"late and oldest"]);
    assert_eq!(entries(&store, &mailbox), kept);
    assert_eq!(counted(&store, &mailbox), (160, 160));
}

/// The eviction order at the cap by count (ADR 0021 section 2.8,
/// "when it is full, the oldest entry is dropped first").
#[test]
fn the_set_evicts_the_oldest_confirm_first_at_max_blobs_per_mailbox() {
    let (_dir, store) = fresh(LIMITS);
    let blobs: [&[u8]; 5] = [b"1", b"2", b"3", b"4", b"5"];
    for (offset, blob) in (0_u64..).zip(blobs) {
        confirm(&store, &id(1), NOW + offset, &[blob]);
    }
    assert_eq!(
        entries(&store, &id(1)),
        blobs[1..]
            .iter()
            .map(|blob| digest(blob))
            .collect::<Vec<_>>()
    );
    assert_eq!(recounted(&store, &id(1)), counted(&store, &id(1)).0);
}

/// a reader whose clock is behind the node's by
/// more than `H` keeps no entry, but its confirm still deletes and raises the
/// floor.
#[test]
fn a_reader_clock_behind_by_more_than_h_stores_no_set_rows_and_still_deletes_the_blobs() {
    let (_dir, store) = fresh(LIMITS);
    assert_eq!(put(&store, &id(1), &[1; 50]), PutOutcome::Stored);
    let behind = NOW - HORIZON;

    confirm(&store, &id(1), behind, &[&[1; 50]]);

    assert_eq!(store.blob_count(&id(1)).unwrap(), 0);
    assert_eq!(entries(&store, &id(1)), Vec::<[u8; 32]>::new());
    assert_eq!(floor(&store, &id(1)), behind - TWO_WINDOWS);
    assert_eq!(counted(&store, &id(1)), (0, 0));
}

#[test]
fn a_confirm_never_deletes_a_blob_of_another_mailbox_with_the_same_digest() {
    let (_dir, store) = fresh(LIMITS);
    assert_eq!(put(&store, &id(1), b"same"), PutOutcome::Stored);
    assert_eq!(put(&store, &id(2), b"same"), PutOutcome::Stored);

    confirm(&store, &id(1), NOW, &[b"same"]);

    assert_eq!(store.blob_count(&id(1)).unwrap(), 0);
    assert_eq!(store.blob_count(&id(2)).unwrap(), 1);
    assert_eq!(entries(&store, &id(2)), Vec::<[u8; 32]>::new());
    assert_eq!(floor(&store, &id(2)), 0);
    assert_eq!(counted(&store, &id(2)).0, 4);
}

#[test]
fn a_confirm_naming_a_digest_this_node_never_stored_still_fills_the_set() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"never stored"]);
    assert_eq!(entries(&store, &id(1)), vec![digest(b"never stored")]);
    assert!(
        store
            .is_confirmed(
                &id(1),
                &BlobDigest::of(b"never stored"),
                ReplayWindow::default().horizon_at(NOW)
            )
            .unwrap()
    );
    assert_eq!(counted(&store, &id(1)), (40, 40));
}

/// The set counts inside the mailbox's own byte
/// cap, so a mailbox that confirms and refills stops at its cap, and another
/// mailbox still gets its whole share.
#[test]
fn a_mailbox_that_confirms_and_refills_stops_at_its_own_byte_cap_while_another_still_accepts() {
    let (_dir, store) = fresh(WIDE_LIMITS);
    assert_eq!(store.mailbox_byte_cap(), 1_000);
    let blobs: Vec<Vec<u8>> = (0..20_u8).map(|n| vec![n; 10]).collect();
    let names: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    // 20 entries: 800 of the 1 000 bytes.
    confirm(&store, &id(1), NOW, &names);
    assert_eq!(counted(&store, &id(1)).0, 800);
    assert_eq!(put(&store, &id(1), &[0xaa; 200]), PutOutcome::Stored);
    assert_eq!(put(&store, &id(1), &[0xbb; 1]), PutOutcome::QuotaExceeded);
    // The other mailbox still has its 1 000.
    assert_eq!(put(&store, &id(2), &[0xcc; 1_000]), PutOutcome::Stored);
    // More confirms of the full mailbox evict its oldest entries instead of
    // passing the cap: the confirm is never refused.
    confirm(&store, &id(1), NOW + 1, &[b"x", b"y"]);
    assert_eq!(counted(&store, &id(1)).0, 1_000);
    assert_eq!(entries(&store, &id(1)).len(), 20);
    assert_eq!(recounted(&store, &id(1)), 1_000);
    assert_eq!(counted(&store, &id(1)).1, 2_000);
}

/// a mailbox full of blobs that confirms 64 digests it never stored
/// keeps none of them (the blobs alone fill its cap), is never over its cap,
/// and the node starts again with the same counts.
#[test]
fn a_mailbox_at_its_cap_confirms_64_unstored_digests_restarts_and_the_node_starts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let blobs: Vec<Vec<u8>> = (0..64_u8).map(|n| vec![n; 3]).collect();
    let names: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    {
        let store = open_at(&path, WIDE_LIMITS);
        assert_eq!(put(&store, &id(1), &[7; 1_000]), PutOutcome::Stored);
        confirm(&store, &id(1), NOW, &names);
        assert_eq!(counted(&store, &id(1)), (1_000, 1_000));
        assert_eq!(entries(&store, &id(1)).len(), 0);
    }
    let store = open_at(&path, WIDE_LIMITS);
    assert_eq!(counted(&store, &id(1)), (1_000, 1_000));
    assert_eq!(store.blob_count(&id(1)).unwrap(), 1);
}

/// The floor and the set survive a restart, and `open` rebuilds
/// the counters with the formula `apply` keeps them by.
#[test]
fn floor_and_set_survive_a_restart_and_the_counters_are_rebuilt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let before = {
        let store = open_at(&path, LIMITS);
        assert_eq!(put(&store, &id(1), &[1; 70]), PutOutcome::Stored);
        assert_eq!(put(&store, &id(1), &[2; 20]), PutOutcome::Stored);
        confirm(&store, &id(1), NOW, &[&[1; 70], b"unstored"]);
        counted(&store, &id(1))
    };
    assert_eq!(before, (100, 100));
    let store = open_at(&path, LIMITS);
    assert_eq!(counted(&store, &id(1)), before);
    assert_eq!(floor(&store, &id(1)), NOW - TWO_WINDOWS);
    let horizon = ReplayWindow::default().horizon_at(NOW);
    for blob in [&[1_u8; 70][..], b"unstored"] {
        assert!(
            store
                .is_confirmed(&id(1), &BlobDigest::of(blob), horizon)
                .unwrap()
        );
    }
    assert!(
        !store
            .is_confirmed(&id(1), &BlobDigest::of(&[2; 20]), horizon)
            .unwrap()
    );
}

#[test]
fn an_entry_past_the_horizon_counts_as_absent_before_it_is_pruned() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"a"]);
    let window = ReplayWindow::default();
    let digest = BlobDigest::of(b"a");
    assert!(
        store
            .is_confirmed(&id(1), &digest, window.horizon_at(NOW + HORIZON - 1))
            .unwrap()
    );
    assert!(
        !store
            .is_confirmed(&id(1), &digest, window.horizon_at(NOW + HORIZON))
            .unwrap()
    );
    assert_eq!(entries(&store, &id(1)).len(), 1, "not pruned by a read");
}

/// A database whose stored floor is not 8 bytes is refused, not read as 0.
#[test]
fn a_corrupt_stored_floor_is_an_error_and_not_a_floor_of_zero() {
    let (_dir, store) = fresh(LIMITS);
    let inner = lock(&store.inner);
    inner
        .conn
        .execute_batch("DROP TABLE mailbox_confirm_floors;")
        .unwrap();
    inner
        .conn
        .execute_batch(
            "CREATE TABLE mailbox_confirm_floors
                 (mailbox_id BLOB PRIMARY KEY, floor_ms BLOB, evicted_up_to_ms BLOB)",
        )
        .unwrap();
    inner
        .conn
        .execute(
            "INSERT INTO mailbox_confirm_floors VALUES (?1, x'0102', x'0000000000000000')",
            [id(1).as_bytes().as_slice()],
        )
        .unwrap();
    drop(inner);
    assert!(matches!(
        store.floor_ms(&id(1)),
        Err(StoreError::Corrupt(Corruption::ConfirmTimeLength))
    ));
}

/// A stored blob length below zero is refused by the confirm that names the
/// blob, not read as 0 bytes released.
#[test]
fn a_confirm_of_a_blob_with_a_negative_stored_length_is_corrupt() {
    let (_dir, store) = fresh(LIMITS);
    assert_eq!(put(&store, &id(1), &[1; 100]), PutOutcome::Stored);
    lock(&store.inner)
        .conn
        .execute("UPDATE blobs SET len = -1", [])
        .unwrap();

    assert!(matches!(
        confirm_at(&store, &id(1), NOW, &[&[1; 100]], NOW),
        Err(StoreError::Corrupt(Corruption::NegativeBlobSize))
    ));
    assert_eq!(store.blob_count(&id(1)).unwrap(), 1, "nothing was deleted");
}

#[test]
fn a_confirmed_set_weighs_its_entries_and_refuses_a_count_that_cannot_be() {
    assert_eq!(confirmed_set_bytes(0), Ok(0));
    assert_eq!(confirmed_set_bytes(3), Ok(3 * CONFIRMED_ENTRY_BYTES));
    assert_eq!(confirmed_set_bytes(-1), Err(Corruption::NegativeEntryCount));
    assert_eq!(
        confirmed_set_bytes(i64::MAX),
        Err(Corruption::ConfirmedSetSizeOverflow)
    );
}

/// The entries of a mailbox that already holds `u64::MAX` bytes cannot be added
/// to its size: the open stops instead of wrapping or saturating the quota.
#[test]
fn a_confirmed_set_added_to_a_full_mailbox_is_a_mailbox_size_overflow() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[&[1; 10]]);
    let mut stored = StoredBytes {
        total: 0,
        per_mailbox: HashMap::from([(id(1), u64::MAX)]),
    };

    let result = add_set_bytes(&lock(&store.inner).conn, &mut stored);

    assert!(matches!(
        result,
        Err(StoreError::Corrupt(Corruption::MailboxSizeOverflow))
    ));
}

/// The control of the test above: the same entry on a mailbox with room adds
/// its 40 bytes to the mailbox and the node.
#[test]
fn a_confirmed_set_added_to_a_mailbox_with_room_counts_its_entries() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[&[1; 10]]);
    let mut stored = StoredBytes {
        total: 5,
        per_mailbox: HashMap::from([(id(1), 7)]),
    };

    add_set_bytes(&lock(&store.inner).conn, &mut stored).unwrap();

    assert_eq!(stored.per_mailbox[&id(1)], 7 + CONFIRMED_ENTRY_BYTES);
    assert_eq!(stored.total, 5 + CONFIRMED_ENTRY_BYTES);
}

#[test]
fn the_eviction_count_is_the_larger_shortfall_and_at_most_every_entry() {
    let room = Room {
        byte_cap: 1_000,
        max_entries: 4,
    };
    assert_eq!(
        entries_to_evict(4, 1_000, room),
        0,
        "exactly at both limits"
    );
    assert_eq!(entries_to_evict(5, 1_000, room), 1, "one over by count");
    assert_eq!(entries_to_evict(4, 1_001, room), 1, "one byte over");
    assert_eq!(entries_to_evict(4, 1_041, room), 2, "41 bytes over");
    assert_eq!(
        entries_to_evict(6, 1_041, room),
        2,
        "the shortfalls tie at 2: by count and by bytes"
    );
    assert_eq!(
        entries_to_evict(2, 1_041, room),
        2,
        "exactly every entry: the shortfall equals the entries held"
    );
    assert_eq!(entries_to_evict(3, 9_999, room), 3, "never more than held");
    assert_eq!(entries_to_evict(0, 9_999, room), 0);
}

/// `blob` put into `mailbox` straight at the store under `rules`, with a real
/// write proof: no `WriteService` pre-check in front of it.
fn put_under(
    store: &SqliteMailboxStore,
    mailbox: &MailboxId,
    blob: &[u8],
    rules: &PutRules,
) -> PutOutcome {
    let proof = proof_for(mailbox, blob);
    store
        .put_under(mailbox, &ProvenBlob::new(blob, proof), rules)
        .unwrap()
}

/// The rules of a client `Put` (or a replica's) at the node time `NOW`.
fn rules(replica: bool) -> PutRules {
    PutRules {
        replica,
        horizon: ReplayWindow::default().horizon_at(NOW),
    }
}

#[test]
fn a_store_put_after_apply_stores_nothing() {
    // Planted-bug control: the set check is in the store's own transaction,
    // not only in the service in front of it.
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"one"]);

    for replica in [false, true] {
        assert_eq!(
            put_under(&store, &id(1), b"one", &rules(replica)),
            PutOutcome::Confirmed,
            "replica {replica}"
        );
    }
    assert_eq!(store.blob_count(&id(1)).unwrap(), 0);
    assert_eq!(counted(&store, &id(1)), (40, 40));
    // Control: another digest is stored.
    assert_eq!(
        put_under(&store, &id(1), b"two", &rules(false)),
        PutOutcome::Stored
    );
}

#[test]
fn a_put_of_a_confirmed_digest_at_the_byte_cap_is_answered_as_applied() {
    // Planted-bug control: the set check comes before the caps, so a
    // full mailbox cannot tell `QUOTA_EXCEEDED` from applied for a
    // confirmed digest.
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW, &[b"confirmed, never stored"]);
    for fill in 0..4_u8 {
        assert_eq!(put(&store, &id(1), &[fill; 100]), PutOutcome::Stored);
    }
    assert_eq!(
        put_under(&store, &id(1), &[9; 100], &rules(false)),
        PutOutcome::QuotaExceeded,
        "the mailbox is full by count"
    );

    assert_eq!(
        put_under(&store, &id(1), b"confirmed, never stored", &rules(false)),
        PutOutcome::Confirmed
    );
}

#[test]
fn a_client_put_below_the_floor_is_refused_at_the_store_and_a_replica_one_stored() {
    let (_dir, store) = fresh(LIMITS);
    // A confirm an hour ahead puts the floor past `NOW`.
    let ahead = NOW + 3_600_000;
    confirm_at(&store, &id(1), ahead, &[b"other"], ahead).unwrap();

    assert_eq!(
        put_under(&store, &id(1), b"late", &rules(false)),
        PutOutcome::BelowFloor
    );
    assert_eq!(
        put_under(&store, &id(1), b"late", &rules(true)),
        PutOutcome::Stored
    );
}

/// The boundary of the authoritative floor check in the store's transaction
/// (ADR 0021 section 2.8): a client `Put` stamped exactly at the floor is
/// stored, one a millisecond below it is refused. `proof_for` signs at `NOW`,
/// so a confirm at `NOW + 2 W` puts the floor on `NOW` and one a millisecond
/// later puts it just above.
#[test]
fn a_client_put_at_exactly_the_floor_is_stored_at_the_store_and_one_below_it_is_refused() {
    let (_dir, store) = fresh(LIMITS);
    confirm(&store, &id(1), NOW + TWO_WINDOWS, &[b"other"]);
    confirm(&store, &id(2), NOW + TWO_WINDOWS + 1, &[b"other"]);
    assert_eq!(floor(&store, &id(1)), NOW, "the floor is the write time");
    assert_eq!(floor(&store, &id(2)), NOW + 1, "the floor is above it");

    assert_eq!(
        put_under(&store, &id(1), b"on the floor", &rules(false)),
        PutOutcome::Stored
    );
    assert_eq!(
        put_under(&store, &id(2), b"below the floor", &rules(false)),
        PutOutcome::BelowFloor
    );
}

/// The transaction honours the watermark (the plan still says "change" because a blob is held,
/// so only the transaction can tell): a confirm at or below the watermark inserts nothing,
/// moves no counter and still deletes its named blob; the watermark only rises and a lower
/// confirm leaves it.
#[test]
fn a_confirm_at_or_below_the_eviction_watermark_inserts_nothing_and_still_deletes_the_blob() {
    let (_dir, store) = fresh(LIMITS);
    let mailbox = id(1);
    assert_eq!(watermark(&store, &mailbox), 0, "nothing evicted yet");
    evict_the_oldest_of_five(&store, &mailbox);
    assert_eq!(put(&store, &mailbox, &[9; 20]), PutOutcome::Stored);
    let (rows, floor_before) = (entries(&store, &mailbox), floor(&store, &mailbox));
    let bytes = counted(&store, &mailbox);

    // At the watermark: the blob goes, no entry comes, the floor stays. Were
    // the two digests inserted, the full set would evict "2" and "3".
    confirm(&store, &mailbox, NOW + 1, &[&[9; 20], b"never entered"]);

    assert_eq!(store.blob_count(&mailbox).unwrap(), 0);
    assert_eq!(entries(&store, &mailbox), rows);
    assert_eq!(floor(&store, &mailbox), floor_before);
    assert_eq!(counted(&store, &mailbox), (bytes.0 - 20, bytes.1 - 20));
    assert_eq!(watermark(&store, &mailbox), NOW + 1);

    // Above it the confirms insert, and once the set evicts an entry of
    // `NOW + 2` the watermark rises to that time: four entries of `NOW + 2`
    // push out the four of `NOW + 1`, a fifth at `NOW + 3` the first of them.
    for blob in [&b"a"[..], b"b", b"c", b"d"] {
        confirm(&store, &mailbox, NOW + 2, &[blob]);
    }
    assert_eq!(watermark(&store, &mailbox), NOW + 1);
    confirm(&store, &mailbox, NOW + 3, &[b"e"]);
    assert_eq!(watermark(&store, &mailbox), NOW + 2);
    let rows = entries(&store, &mailbox);
    assert!(rows.contains(&digest(b"e")) && !rows.contains(&digest(b"a")));

    // Below it again: nothing is inserted and the watermark never goes down.
    confirm(&store, &mailbox, NOW + 1, &[b"too old"]);
    confirm(&store, &mailbox, NOW + 2, &[b"at it"]);
    assert_eq!(entries(&store, &mailbox), rows);
    assert_eq!(watermark(&store, &mailbox), NOW + 2);
}

/// The plan honours the watermark, in the second shape of the churn: the set evicted a confirm
/// and then has room (a restart with a higher `max_blobs_per_mailbox`). A replay of the evicted
/// confirm and an older late confirm both insert nothing and open no transaction, and the set
/// keeps its rows.
#[test]
fn after_an_eviction_a_replay_and_an_older_late_confirm_insert_nothing_even_when_the_set_has_room()
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let rows = {
        let store = open_at(&path, LIMITS);
        evict_the_oldest_of_five(&store, &id(1));
        entries(&store, &id(1))
    };
    let store = open_at(&path, WIDE_LIMITS);
    let begins = SqliteMailboxStore::immediate_begins_on_this_thread();

    for _ in 0..100 {
        confirm(&store, &id(1), NOW + 1, &[b"1"]);
        confirm(&store, &id(1), NOW, &[b"late"]);
    }

    assert_eq!(entries(&store, &id(1)), rows, "the set has room, yet");
    assert_eq!(
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        begins,
        "no transaction"
    );
    assert_eq!(watermark(&store, &id(1)), NOW + 1);
}

/// A confirm whose own new entry is evicted at once (it is the oldest of a full
/// set) still raises the watermark to its time, so its replay opens no
/// transaction.
#[test]
fn a_confirm_that_evicts_its_own_entry_raises_the_watermark_to_its_time() {
    let (_dir, store) = fresh(LIMITS);
    let mailbox = id(1);
    for offset in [10_u64, 20, 30, 40] {
        confirm(&store, &mailbox, NOW + offset, &[&offset.to_be_bytes()]);
    }
    assert_eq!(watermark(&store, &mailbox), 0, "the set is at its cap only");
    let rows = entries(&store, &mailbox);
    let begins = SqliteMailboxStore::immediate_begins_on_this_thread();

    confirm(&store, &mailbox, NOW + 5, &[b"oldest"]);

    assert_eq!(
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        begins + 1,
        "inserted and evicted at once is one commit"
    );
    assert_eq!(watermark(&store, &mailbox), NOW + 5);
    assert_eq!(entries(&store, &mailbox), rows);
    confirm(&store, &mailbox, NOW + 5, &[b"oldest"]);
    assert_eq!(
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        begins + 1,
        "its replay opens none"
    );
}

/// The watermark is in the file: after a restart a replay of an evicted confirm
/// still inserts nothing.
#[test]
fn the_eviction_watermark_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let rows = {
        let store = open_at(&path, LIMITS);
        evict_the_oldest_of_five(&store, &id(1));
        entries(&store, &id(1))
    };
    let store = open_at(&path, LIMITS);
    assert_eq!(watermark(&store, &id(1)), NOW + 1);

    confirm(&store, &id(1), NOW + 1, &[b"1"]);

    assert_eq!(entries(&store, &id(1)), rows);
    assert_eq!(watermark(&store, &id(1)), NOW + 1);
}
