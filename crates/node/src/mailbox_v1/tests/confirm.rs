// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmMailbox` through the dispatch of `/pigeon/mailbox/1` (ADR 0021
//! sections 2.8 and 2.11, holder SL-HOLD-PS162 H1, H6 and H7), over the
//! `SQLite` store the node runs with, with real mailbox keys, real write keys
//! and real `XEdDSA` signatures, and a clock the tests move.
//!
//! The work of a refusal is counted at the transactions: the store counts the
//! `Immediate` transactions it begins on the test's thread (a unit-test probe),
//! and `PRAGMA data_version` read from a second connection moves only when
//! another connection commits. A refused or replayed confirm moves neither.

use std::{
    num::NonZeroU64,
    path::{Path, PathBuf},
    time::Duration,
};

use pigeon_crypto::{
    mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
    mailbox_key::MailboxKey,
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_proto::mailbox_v1::{ConfirmMailbox, MailboxBlobDigests, Put, WriteProof};
use rusqlite::Connection;

use super::*;
use crate::{
    mailbox_v1::{
        ConfirmParts, ConfirmService,
        replay::{CONFIRM_REPAIR_HORIZON_MS, ConfirmState as _, node_time_ms},
    },
    store::SqliteMailboxStore,
};

/// The window of the fixture: 300 s, the default.
const WINDOW_MS: u64 = 300_000;

/// Four slots over 10 000 bytes, at most 4 blobs (and 4 entries) a mailbox.
const STORE_LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 10_000,
    max_blobs_per_mailbox: 4,
    mailbox_slots: NonZeroU64::new(4),
};

/// A node over the `SQLite` store, which is the registry, the blob store and
/// the confirm state, as in the production wiring.
struct Confirming {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Arc<SqliteMailboxStore>,
    clock: Arc<ManualClock>,
    service: MailboxV1Service,
    local: PeerId,
}

/// The owner of one registered mailbox: its mailbox key and its write key.
struct Reader {
    mailbox_key: MailboxKey,
    write_key: MailboxWriteKey,
}

impl Confirming {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mailboxes.db");
        let store = Arc::new(SqliteMailboxStore::open(&path, STORE_LIMITS).unwrap());
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let challenges = Arc::new(ChallengeBook::new(LIMITS, clock.clone()).unwrap());
        let reads = MailboxReadAuth::new(store.clone(), challenges).unwrap();
        let window = ReplayWindow::default();
        let writes = WriteService::new(WriteParts {
            registry: store.clone(),
            store: store.clone(),
            confirms: store.clone(),
            clock: clock.clone(),
            window,
        })
        .unwrap();
        let confirms = ConfirmService::new(ConfirmParts {
            registry: store.clone(),
            confirms: store.clone(),
            clock: clock.clone(),
            window,
        })
        .unwrap();
        let service = MailboxV1Service::new(
            RegistrationService::new(store.clone(), open(16)),
            Arc::new(reads),
            writes,
            store.clone(),
        )
        .serving_confirms(Arc::new(confirms));
        Self {
            _dir: dir,
            path,
            store,
            clock,
            service,
            local: PeerId::random(),
        }
    }

    fn handle_from(&self, request: &Request, replica_treatment: bool) -> Response {
        self.service.handle(
            Peers {
                local: &self.local,
                remote: &PeerId::random(),
                source: None,
                replica_treatment,
            },
            request,
        )
    }

    fn handle(&self, request: &Request) -> Response {
        self.handle_from(request, false)
    }

    fn now_ms(&self) -> u64 {
        node_time_ms(self.clock.as_ref())
    }

    /// A mailbox registered at version 1.
    fn reader(&self) -> Reader {
        let reader = Reader {
            mailbox_key: MailboxKey::generate_for_tests().unwrap(),
            write_key: MailboxWriteKey::generate_for_tests().unwrap(),
        };
        let record = MailboxRegistration::sign(
            &reader.mailbox_key,
            1,
            &reader.write_key.public_key().unwrap(),
        )
        .unwrap();
        assert_eq!(
            self.handle(&Request::Register(wire(&record))),
            Response::Register
        );
        reader
    }

    fn stored(&self, reader: &Reader, blob: &[u8]) {
        let put = reader.put(blob, self.now_ms());
        assert_eq!(self.handle(&Request::Put(put)), Response::Put);
    }

    fn blobs_of(&self, mailbox_id: &MailboxId) -> u64 {
        self.store.blob_count(mailbox_id).unwrap()
    }

    fn floor_of(&self, mailbox_id: &MailboxId) -> u64 {
        self.store.floor_ms(mailbox_id).unwrap()
    }

    fn is_confirmed(&self, mailbox_id: &MailboxId, blob: &[u8]) -> bool {
        self.store
            .is_confirmed(
                mailbox_id,
                &BlobDigest::of(blob),
                ReplayWindow::default().horizon_at(self.now_ms()),
            )
            .unwrap()
    }
}

impl Reader {
    fn id(&self) -> MailboxId {
        self.mailbox_key.public_key().unwrap().mailbox_id()
    }

    fn put(&self, blob: &[u8], timestamp_ms: u64) -> Put {
        let proof =
            MailboxWriteProof::sign(&self.write_key, &self.id(), timestamp_ms, blob).unwrap();
        Put {
            mailbox_id: self.id(),
            blob: blob.to_vec(),
            replica: false,
            proof: WriteProof {
                timestamp_ms,
                signature: *proof.signature().as_bytes(),
            },
        }
    }

    /// The confirm of `blobs` at `confirm_ts_ms`, signed by this mailbox key.
    fn confirm(&self, confirm_ts_ms: u64, blobs: &[&[u8]]) -> ConfirmMailbox {
        signed_confirm(&self.mailbox_key, self.id(), confirm_ts_ms, blobs)
    }
}

/// The confirm of `blobs` in `mailbox_id`, signed by `key` (the mailbox's key
/// or another one).
fn signed_confirm(
    key: &MailboxKey,
    mailbox_id: MailboxId,
    confirm_ts_ms: u64,
    blobs: &[&[u8]],
) -> ConfirmMailbox {
    let digests = digests_of(blobs);
    let signature = *MailboxConfirmProof::sign(key, confirm_ts_ms, &digests)
        .unwrap()
        .as_bytes();
    ConfirmMailbox {
        mailbox_id,
        confirm_ts_ms,
        digests,
        signature,
    }
}

fn digests_of(blobs: &[&[u8]]) -> MailboxBlobDigests {
    let mut digests: Vec<_> = blobs
        .iter()
        .map(|blob| confirm_digest(&BlobDigest::of(blob)))
        .collect();
    digests.sort_unstable_by_key(|digest| *digest.as_bytes());
    MailboxBlobDigests::new(digests).unwrap()
}

fn confirm_request(confirm: &ConfirmMailbox) -> Request {
    Request::ConfirmMailbox(confirm.clone())
}

/// `PRAGMA data_version` of a connection of its own: it changes when any other
/// connection commits to the file.
struct Witness(Connection);

impl Witness {
    fn of(path: &Path) -> Self {
        Self(Connection::open(path).unwrap())
    }

    fn version(&self) -> i64 {
        self.0
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .unwrap()
    }
}

/// The rows of the confirm tables of `mailbox_id`, read on a second connection.
fn confirm_rows(path: &Path, mailbox_id: &MailboxId) -> (i64, i64) {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT (SELECT COUNT(*) FROM mailbox_confirm_floors WHERE mailbox_id = ?1),
                    (SELECT COUNT(*) FROM mailbox_confirmed WHERE mailbox_id = ?1)",
            [mailbox_id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

#[test]
fn a_confirm_by_the_mailbox_key_deletes_the_blob_and_a_put_of_it_is_answered_as_applied() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    node.stored(&reader, b"two");
    let now = node.now_ms();

    let answer = node.handle(&confirm_request(&reader.confirm(now, &[b"one"])));

    assert_eq!(answer, Response::ConfirmMailbox);
    assert_eq!(node.blobs_of(&reader.id()), 1);
    assert_eq!(node.floor_of(&reader.id()), now - 2 * WINDOW_MS);
    assert!(node.is_confirmed(&reader.id(), b"one"));
    // The same blob again, from a client and from a peer with replica
    // treatment: answered as applied, not stored.
    let again = reader.put(b"one", now);
    assert_eq!(node.handle(&Request::Put(again.clone())), Response::Put);
    let replica = Put {
        replica: true,
        ..again
    };
    assert_eq!(
        node.handle_from(&Request::Put(replica), true),
        Response::Put
    );
    assert_eq!(node.blobs_of(&reader.id()), 1);
}

#[test]
fn a_confirm_at_exactly_now_plus_w_is_applied_and_one_ms_later_is_refused_with_the_node_time() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let now = node.now_ms();

    let late = reader.confirm(now + WINDOW_MS + 1, &[b"one"]);
    assert_eq!(
        node.handle(&confirm_request(&late)),
        Response::TimestampRefused { node_time_ms: now }
    );
    assert_eq!(node.blobs_of(&reader.id()), 1, "a refusal deletes nothing");
    assert_eq!(confirm_rows(&node.path, &reader.id()), (0, 0));

    let edge = reader.confirm(now + WINDOW_MS, &[b"one"]);
    assert_eq!(
        node.handle(&confirm_request(&edge)),
        Response::ConfirmMailbox
    );
    assert_eq!(node.blobs_of(&reader.id()), 0);
}

/// Holder D3: the window refusal reveals the clock only, the same for a held,
/// an unknown and a tombstoned mailbox.
#[test]
fn a_window_refusal_answers_the_same_for_a_known_and_an_unknown_mailbox() {
    let node = Confirming::new();
    let known = node.reader();
    let tombstoned = node.reader();
    assert!(node.store.remove(&tombstoned.id()).unwrap());
    let unknown = Reader {
        mailbox_key: MailboxKey::generate_for_tests().unwrap(),
        write_key: MailboxWriteKey::generate_for_tests().unwrap(),
    };
    let ahead = node.now_ms() + WINDOW_MS + 1;
    let answers: Vec<Response> = [&known, &tombstoned, &unknown]
        .iter()
        .map(|reader| node.handle(&confirm_request(&reader.confirm(ahead, &[b"x"]))))
        .collect();
    let expected = Response::TimestampRefused {
        node_time_ms: node.now_ms(),
    };
    assert_eq!(answers, vec![expected.clone(), expected.clone(), expected]);
}

/// Killer of hand patch M1 (the apply before the verify): a confirm signed by
/// another key is `DENIED` and leaves the blob, the floor and the set as they
/// were.
#[test]
fn a_confirm_signed_by_another_key_is_denied_and_changes_nothing() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let stranger = MailboxKey::generate_for_tests().unwrap();
    let forged = signed_confirm(&stranger, reader.id(), node.now_ms(), &[b"one"]);

    assert_eq!(node.handle(&confirm_request(&forged)), denied());

    assert_eq!(node.blobs_of(&reader.id()), 1);
    assert_eq!(node.floor_of(&reader.id()), 0);
    assert!(!node.is_confirmed(&reader.id(), b"one"));
    assert_eq!(confirm_rows(&node.path, &reader.id()), (0, 0));
    // Control: the mailbox's own key deletes it.
    let honest = reader.confirm(node.now_ms(), &[b"one"]);
    assert_eq!(
        node.handle(&confirm_request(&honest)),
        Response::ConfirmMailbox
    );
    assert_eq!(node.blobs_of(&reader.id()), 0);
}

#[test]
fn a_confirm_with_a_changed_time_or_digest_list_is_denied() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let now = node.now_ms();
    let signed = reader.confirm(now, &[b"one"]);
    let other_time = ConfirmMailbox {
        confirm_ts_ms: now - 1,
        ..signed.clone()
    };
    let other_list = ConfirmMailbox {
        digests: digests_of(&[b"one", b"two"]),
        ..signed.clone()
    };
    let mut flipped = signed;
    flipped.signature[0] ^= 1;
    for request in [other_time, other_list, flipped] {
        assert_eq!(node.handle(&confirm_request(&request)), denied());
    }
    assert_eq!(node.blobs_of(&reader.id()), 1);
}

#[test]
fn a_confirm_for_an_unknown_mailbox_stores_nothing() {
    let node = Confirming::new();
    let tombstoned = node.reader();
    assert!(node.store.remove(&tombstoned.id()).unwrap());
    let unknown = MailboxKey::generate_for_tests().unwrap();
    let unknown_id = unknown.public_key().unwrap().mailbox_id();
    let now = node.now_ms();
    // Validly signed by the key of the id, so only the missing registration
    // refuses them.
    let requests = [
        signed_confirm(&unknown, unknown_id, now, &[b"x"]),
        tombstoned.confirm(now, &[b"x"]),
    ];
    for request in &requests {
        assert_eq!(node.handle(&confirm_request(request)), denied());
    }
    assert_eq!(confirm_rows(&node.path, &unknown_id), (0, 0));
    assert_eq!(confirm_rows(&node.path, &tombstoned.id()), (0, 0));
}

/// Criterion 1, "can be applied by replicas": a confirm has no lower time
/// bound and no node binding, so a late confirm from any connection applies.
#[test]
fn a_late_confirm_from_a_replica_connection_is_applied() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let long_ago = node.now_ms() - 10 * WINDOW_MS;
    let confirm = reader.confirm(long_ago, &[b"one"]);
    assert_eq!(
        node.handle_from(&confirm_request(&confirm), true),
        Response::ConfirmMailbox
    );
    assert_eq!(node.blobs_of(&reader.id()), 0);
    assert_eq!(node.floor_of(&reader.id()), long_ago - 2 * WINDOW_MS);
}

/// Criterion 1, "a late replica not lost": a replica `Put` below the floor of a
/// blob nobody confirmed is stored, a client one is not.
#[test]
fn a_replica_put_below_the_floor_is_stored_and_a_client_one_is_denied() {
    let node = Confirming::new();
    let reader = node.reader();
    let now = node.now_ms();
    let confirm = reader.confirm(now + WINDOW_MS, &[b"read"]);
    assert_eq!(
        node.handle(&confirm_request(&confirm)),
        Response::ConfirmMailbox
    );
    let floor = node.floor_of(&reader.id());
    assert_eq!(floor, now - WINDOW_MS);
    let below = reader.put(b"late", floor - 1);
    let replica = Put {
        replica: true,
        ..below.clone()
    };
    assert_eq!(
        node.handle_from(&Request::Put(replica), true),
        Response::Put
    );
    assert_eq!(node.blobs_of(&reader.id()), 1);
    // A client `Put` of another blob at that time is out of the window first.
    let client = reader.put(b"client", floor - 1);
    assert_eq!(
        node.handle(&Request::Put(client)),
        Response::TimestampRefused { node_time_ms: now }
    );
    assert_eq!(node.blobs_of(&reader.id()), 1);
}

/// Holder H6 (L4) and M13: a forged confirm (another key, an unknown id, a
/// tombstoned id) opens no transaction of the mailbox store and commits
/// nothing, however often it is sent.
#[test]
fn a_forged_confirm_opens_no_store_transaction() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let tombstoned = node.reader();
    assert!(node.store.remove(&tombstoned.id()).unwrap());
    let unknown = MailboxKey::generate_for_tests().unwrap();
    let now = node.now_ms();
    let stranger = MailboxKey::generate_for_tests().unwrap();
    let cases = [
        (
            "bad key",
            signed_confirm(&stranger, reader.id(), now, &[b"one"]),
        ),
        (
            "unknown id",
            signed_confirm(
                &unknown,
                unknown.public_key().unwrap().mailbox_id(),
                now,
                &[b"one"],
            ),
        ),
        ("tombstoned id", tombstoned.confirm(now, &[b"one"])),
    ];
    let witness = Witness::of(&node.path);
    for (name, forged) in &cases {
        let (begins, version) = (
            SqliteMailboxStore::immediate_begins_on_this_thread(),
            witness.version(),
        );
        for _ in 0..100 {
            assert_eq!(node.handle(&confirm_request(forged)), denied(), "{name}");
        }
        assert_eq!(
            SqliteMailboxStore::immediate_begins_on_this_thread(),
            begins,
            "{name}"
        );
        assert_eq!(witness.version(), version, "{name}");
    }
    assert_eq!(node.blobs_of(&reader.id()), 1);
}

/// Review SL-REV-PS162 r3 and M16 (M15 is killed in the store tests; the second
/// shape, an older late confirm while the set has room, is in
/// `store::sqlite::confirm::tests`): entries of the time of an evicted confirm
/// with a larger `seq` stayed, so replaying it would, without the eviction
/// watermark, insert its digest and push another entry out. It inserts nothing,
/// opens no write transaction and commits nothing; the answer is the first one.
#[test]
fn a_replay_of_an_evicted_confirm_commits_nothing_after_a_later_entry_of_its_time() {
    let node = Confirming::new();
    let reader = node.reader();
    let now = node.now_ms();
    let evicted = reader.confirm(now, &[b"x"]);
    assert_eq!(
        node.handle(&confirm_request(&evicted)),
        Response::ConfirmMailbox
    );
    // Four more of its time fill the set of 4 and push the first one out: the
    // one with the smallest `seq`.
    for blob in [&b"y1"[..], b"y2", b"y3", b"y4"] {
        let later = reader.confirm(now, &[blob]);
        assert_eq!(
            node.handle(&confirm_request(&later)),
            Response::ConfirmMailbox
        );
    }
    assert!(!node.is_confirmed(&reader.id(), b"x"), "evicted");
    assert!(node.is_confirmed(&reader.id(), b"y1"), "kept");
    let witness = Witness::of(&node.path);
    let (rows, begins, version) = (
        confirm_rows(&node.path, &reader.id()),
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        witness.version(),
    );

    for _ in 0..100 {
        assert_eq!(
            node.handle(&confirm_request(&evicted)),
            Response::ConfirmMailbox
        );
    }

    assert_eq!(confirm_rows(&node.path, &reader.id()), rows);
    assert_eq!(
        SqliteMailboxStore::immediate_begins_on_this_thread(),
        begins
    );
    assert_eq!(witness.version(), version);
    assert!(!node.is_confirmed(&reader.id(), b"x"), "still evicted");
    assert!(
        node.is_confirmed(&reader.id(), b"y1"),
        "nothing was pushed out"
    );
}

/// Holder H6 (L5) and M12: a replayed confirm changes nothing, so it opens no
/// write transaction and commits nothing, also once its entry was pruned and
/// once the set evicted entries; its answer is the first answer.
#[test]
fn a_replayed_confirm_opens_no_write_transaction_and_commits_nothing() {
    let node = Confirming::new();
    let reader = node.reader();
    node.stored(&reader, b"one");
    let now = node.now_ms();
    let first_confirm = reader.confirm(now, &[b"one", b"unstored"]);
    let first = node.handle(&confirm_request(&first_confirm));
    assert_eq!(first, Response::ConfirmMailbox);
    let witness = Witness::of(&node.path);
    let replays_change_nothing = |confirm: &ConfirmMailbox, name: &str| {
        let state = (
            node.floor_of(&reader.id()),
            confirm_rows(&node.path, &reader.id()),
        );
        let (begins, version) = (
            SqliteMailboxStore::immediate_begins_on_this_thread(),
            witness.version(),
        );
        for _ in 0..100 {
            assert_eq!(node.handle(&confirm_request(confirm)), first, "{name}");
        }
        assert_eq!(
            SqliteMailboxStore::immediate_begins_on_this_thread(),
            begins,
            "{name}"
        );
        assert_eq!(witness.version(), version, "{name}");
        assert_eq!(
            (
                node.floor_of(&reader.id()),
                confirm_rows(&node.path, &reader.id())
            ),
            state,
            "{name}"
        );
    };
    replays_change_nothing(&first_confirm, "replay");

    // The set at its cap of 4 by count: newer confirms evict the two entries of
    // the first; its time is at or below the eviction watermark, so replaying it
    // inserts nothing and is no change.
    for (offset, blob) in [(1_u64, &b"a"[..]), (2, b"b"), (3, b"c"), (4, b"d")] {
        let newer = reader.confirm(now + offset, &[blob]);
        assert_eq!(
            node.handle(&confirm_request(&newer)),
            Response::ConfirmMailbox
        );
    }
    assert!(!node.is_confirmed(&reader.id(), b"one"), "evicted");
    replays_change_nothing(&first_confirm, "replay after an eviction");

    // After the horizon a confirm prunes the expired entries; the first
    // confirm is then expired on arrival.
    node.clock
        .advance(Duration::from_millis(CONFIRM_REPAIR_HORIZON_MS + 5));
    let pruning = reader.confirm(node.now_ms(), &[b"e"]);
    assert_eq!(
        node.handle(&confirm_request(&pruning)),
        Response::ConfirmMailbox
    );
    assert_eq!(confirm_rows(&node.path, &reader.id()), (1, 1));
    replays_change_nothing(&first_confirm, "replay after a prune");
    replays_change_nothing(&pruning, "replay of the pruning confirm");
}
