// SPDX-License-Identifier: AGPL-3.0-only
//! What the table in memory holds after each event of a mailbox and of a token,
//! beside the file (ADR 0038 section 2.2).

use std::{num::NonZeroU64, path::PathBuf, time::Duration};

use pigeon_crypto::error::MailboxRegistrationError;

use super::*;
use crate::{
    admission_tokens::TokenId,
    registry::{
        MailboxRegistry as _, RegisterOutcome,
        tests::{HOUR_MS, NOW_MS, Owner, closed, new_token, open, token_node},
    },
    store::{AdmissionTokenFile, Corruption, SqliteMailboxStore, StoreLimits, tests::LIMITS},
};

/// The mailboxes of the network of the tests.
const SLOTS: u64 = 4;

/// The file of one private network, and the store of the node that runs on it.
struct Network {
    folder: tempfile::TempDir,
    store: SqliteMailboxStore,
}

fn unlisted(path: &std::path::Path) -> Result<SqliteMailboxStore, StoreError> {
    let mailbox_slots = NonZeroU64::new(SLOTS);
    SqliteMailboxStore::open_unlisted(
        path,
        StoreLimits {
            mailbox_slots,
            ..LIMITS
        },
    )
}

impl Network {
    /// A node that started on a file with `tokens`, good for an hour.
    fn with_tokens(tokens: &[AdmissionTokenHash]) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("mailboxes.db");
        drop(unlisted(&path).unwrap());
        for token in tokens {
            issue(&path, token);
        }
        let store = unlisted(&path).unwrap();
        Self { folder, store }
    }

    /// The same with `owner` in it at version 1.
    fn with_mailbox(owner: &Owner) -> (Self, MailboxRegistration) {
        let token = new_token().hash();
        let network = Self::with_tokens(&[token]);
        let record = owner.record(1);
        assert_eq!(network.admit(&record, token), RegisterOutcome::Registered);
        (network, record)
    }

    fn path(&self) -> PathBuf {
        self.folder.path().join("mailboxes.db")
    }

    fn admit(&self, record: &MailboxRegistration, token: AdmissionTokenHash) -> RegisterOutcome {
        self.store
            .register(record, token_node(SLOTS, Some(token)))
            .unwrap()
    }

    fn update(&self, record: &MailboxRegistration) -> RegisterOutcome {
        self.store
            .register(record, token_node(SLOTS, None))
            .unwrap()
    }

    fn known(&self) -> &KnownKeys {
        self.store.known.as_ref().unwrap()
    }

    /// Whether the table in memory lets a request with `token` for a new mailbox pass.
    fn passes(&self, token: AdmissionTokenHash) -> bool {
        let request = token_node(SLOTS, Some(token));
        !self.known().refuses(&Owner::new().id(), &request)
    }

    /// What a reader of the file finds, and what the table in memory says.
    fn in_file_and_memory(&self, id: &MailboxId) -> [Option<MailboxRegistration>; 2] {
        let file = SqliteMailboxStore::open(&self.path(), LIMITS).unwrap();
        [
            file.registration(id).unwrap(),
            self.store.registration(id).unwrap(),
        ]
    }

    /// The node after a crash: no memory, the same file.
    fn restarted(self) -> Self {
        let path = self.path();
        let Self { folder, store } = self;
        drop(store);
        Self {
            store: unlisted(&path).unwrap(),
            folder,
        }
    }

    /// Another handle that reads the file until it is dropped, so no commit of the
    /// store succeeds and none waits.
    fn no_commit_succeeds(&self) -> Connection {
        lock(&self.store.inner)
            .conn
            .busy_timeout(Duration::ZERO)
            .unwrap();
        let reader = Connection::open(self.path()).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM mailbox_registrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        reader
    }
}

fn issue(path: &std::path::Path, token: &AdmissionTokenHash) {
    let most = NonZeroU64::new(100).unwrap();
    AdmissionTokenFile::open(path)
        .unwrap()
        .issue(token, NOW_MS + HOUR_MS, NOW_MS, most)
        .unwrap();
}

const CLOSED: RegisterOutcome = RegisterOutcome::Refused(RegisterRefusal::Closed);

#[test]
fn a_store_that_opens_knows_every_mailbox_and_token_and_has_room_for_the_rest() {
    let token = new_token().hash();
    let owner = Owner::new();
    let (network, record) = Network::with_mailbox(&owner);
    issue(&network.path(), &token);

    let network = network.restarted();

    assert_eq!(network.in_file_and_memory(&owner.id()), [Some(record); 2]);
    assert!(network.passes(token));
    assert!(!network.passes(new_token().hash()));
    let room = network.known().held().mailboxes.capacity();
    assert!(room >= usize::try_from(SLOTS).unwrap(), "{room}");
}

#[test]
fn a_row_that_does_not_decode_refuses_the_open() {
    for (damage, expected) in [
        (
            "UPDATE mailbox_registrations SET version = x'01'",
            Corruption::VersionLength,
        ),
        (
            "UPDATE mailbox_registrations SET mailbox_id = zeroblob(32)",
            Corruption::RegistrationMisfiled,
        ),
        (
            "UPDATE mailbox_registrations SET mailbox_public_key = zeroblob(33)",
            Corruption::RegistrationNotCanonical,
        ),
    ] {
        let (network, _) = Network::with_mailbox(&Owner::new());
        let file = Connection::open(network.path()).unwrap();
        file.pragma_update(None, "ignore_check_constraints", true)
            .unwrap();
        assert_eq!(file.execute(damage, []).unwrap(), 1);
        let refused = unlisted(&network.path());
        assert!(
            matches!(&refused, Err(StoreError::Corrupt(found)) if *found == expected),
            "{damage}: {refused:?}"
        );
    }
}

#[test]
fn a_new_mailbox_is_known_and_its_token_is_not() {
    let token = new_token().hash();
    let network = Network::with_tokens(&[token]);
    let owner = Owner::new();
    let record = owner.record(1);
    assert_eq!(network.in_file_and_memory(&owner.id()), [None; 2]);

    assert_eq!(network.admit(&record, token), RegisterOutcome::Registered);

    assert_eq!(network.in_file_and_memory(&owner.id()), [Some(record); 2]);
    assert!(!network.passes(token));
    assert_eq!(network.admit(&Owner::new().record(1), token), CLOSED);
}

#[test]
fn a_higher_version_replaces_the_known_record_and_a_lower_one_does_not() {
    let owner = Owner::new();
    let (network, first) = Network::with_mailbox(&owner);
    let second = owner.record(2);

    assert_eq!(network.update(&second), RegisterOutcome::Updated);
    assert_eq!(network.in_file_and_memory(&owner.id()), [Some(second); 2]);

    assert_eq!(
        network.update(&first),
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert_eq!(network.in_file_and_memory(&owner.id()), [Some(second); 2]);
}

/// A commit can store the record and still answer an error. Here another handle stored
/// it, so the file has it and the memory does not.
#[test]
fn a_repeat_puts_back_a_record_that_only_the_file_has() {
    let token = new_token().hash();
    let network = Network::with_tokens(&[token]);
    let owner = Owner::new();
    let record = owner.record(1);
    SqliteMailboxStore::open(&network.path(), LIMITS)
        .unwrap()
        .register(&record, open(10))
        .unwrap();
    assert_eq!(
        network.in_file_and_memory(&owner.id()),
        [Some(record), None]
    );

    assert_eq!(
        network.admit(&record, token),
        RegisterOutcome::AlreadyRegistered
    );

    assert_eq!(network.in_file_and_memory(&owner.id()), [Some(record); 2]);
}

#[test]
fn a_commit_that_fails_changes_nothing_that_is_known() {
    let (token, owner) = (new_token().hash(), Owner::new());
    let (network, first) = Network::with_mailbox(&owner);
    issue(&network.path(), &token);
    let network = network.restarted();
    let (second, other) = (owner.record(2), Owner::new());
    let new = other.record(1);

    let reader = network.no_commit_succeeds();
    let replaced = network.store.register(&second, token_node(SLOTS, None));
    let stored = network.store.register(&new, token_node(SLOTS, Some(token)));
    let removed = network.store.remove(&owner.id());
    assert!(replaced.is_err() && stored.is_err() && removed.is_err());

    assert_eq!(
        network.store.registration(&owner.id()).unwrap(),
        Some(first)
    );
    assert_eq!(network.store.registration(&other.id()).unwrap(), None);
    assert!(network.passes(token));
    drop(reader);
    assert_eq!(network.update(&second), RegisterOutcome::Updated);
    assert_eq!(network.admit(&new, token), RegisterOutcome::Registered);
}

#[test]
fn a_removed_mailbox_is_unknown_and_its_old_record_is_refused_like_a_new_one() {
    let owner = Owner::new();
    let (network, record) = Network::with_mailbox(&owner);

    assert!(network.store.remove(&owner.id()).unwrap());

    assert_eq!(network.in_file_and_memory(&owner.id()), [None; 2]);
    assert_eq!(network.update(&record), CLOSED);
    assert_eq!(network.update(&Owner::new().record(1)), CLOSED);
}

#[test]
fn a_token_is_good_until_the_time_it_expires_at() {
    let token = new_token().hash();
    let network = Network::with_tokens(&[token]);
    let refused_at = |now_ms| {
        let request = Admission {
            now_ms,
            ..token_node(SLOTS, Some(token))
        };
        network.known().refuses(&Owner::new().id(), &request)
    };
    let expires = NOW_MS + HOUR_MS;
    assert!(!refused_at(expires - 1));
    assert!(refused_at(expires));
    assert!(refused_at(expires + 1));
}

#[test]
fn a_token_revoked_beside_the_node_is_refused_by_the_file_and_then_unknown() {
    let token = new_token().hash();
    let network = Network::with_tokens(&[token]);
    AdmissionTokenFile::open(&network.path())
        .unwrap()
        .revoke(&TokenId::of(&token), NOW_MS)
        .unwrap();
    assert!(network.passes(token));

    assert_eq!(network.admit(&Owner::new().record(1), token), CLOSED);

    assert!(!network.passes(token));
}

#[test]
fn a_token_issued_while_the_store_is_open_is_known_from_the_next_open_on() {
    let network = Network::with_tokens(&[]);
    let token = new_token().hash();
    issue(&network.path(), &token);
    assert_eq!(network.admit(&Owner::new().record(1), token), CLOSED);

    let network = network.restarted();

    assert_eq!(
        network.admit(&Owner::new().record(1), token),
        RegisterOutcome::Registered
    );
}

/// The node stops between the commit and the change in memory: here another handle
/// commits, and the node starts again.
#[test]
fn a_store_that_opens_after_a_crash_knows_what_was_committed() {
    let (kept, removed, added) = (Owner::new(), Owner::new(), Owner::new());
    let tokens = [new_token().hash(), new_token().hash()];
    let network = Network::with_tokens(&tokens);
    network.admit(&kept.record(1), tokens[0]);
    network.admit(&removed.record(1), tokens[1]);
    let (newer, new) = (kept.record(2), added.record(1));
    let other = SqliteMailboxStore::open(&network.path(), LIMITS).unwrap();
    other.register(&newer, open(10)).unwrap();
    other.register(&new, open(10)).unwrap();
    other.remove(&removed.id()).unwrap();
    drop(other);

    let network = network.restarted();

    for (owner, held) in [(kept, Some(newer)), (added, Some(new)), (removed, None)] {
        assert_eq!(network.in_file_and_memory(&owner.id()), [held; 2]);
    }
}

/// The whole file is locked by another handle: whoever asks it hears an error.
#[test]
fn a_request_with_no_key_and_no_live_token_is_answered_without_the_file() {
    let owner = Owner::new();
    let (network, record) = Network::with_mailbox(&owner);
    lock(&network.store.inner)
        .conn
        .busy_timeout(Duration::ZERO)
        .unwrap();
    let other = Connection::open(network.path()).unwrap();
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let stranger = Owner::new();
    assert_eq!(network.store.registration(&stranger.id()).unwrap(), None);
    assert_eq!(
        network.store.registration(&owner.id()).unwrap(),
        Some(record)
    );
    assert_eq!(network.update(&stranger.record(1)), CLOSED);
    assert_eq!(
        network.admit(&stranger.record(1), new_token().hash()),
        CLOSED
    );
    let update = owner.record(2);
    assert!(network.store.register(&update, closed()).is_err());
}

#[test]
fn members_that_replace_one_mailbox_at_once_leave_the_memory_equal_to_the_file() {
    let owner = Owner::new();
    let (network, _) = Network::with_mailbox(&owner);
    let versions: Vec<_> = (2..=9).map(|version| owner.record(version)).collect();
    std::thread::scope(|threads| {
        for record in &versions {
            threads.spawn(|| network.store.register(record, token_node(SLOTS, None)));
        }
    });
    let [file, memory] = network.in_file_and_memory(&owner.id());
    assert!(file.is_some_and(|record| record.version() > 1));
    assert_eq!(file, memory);
}

/// The most bytes of the table: 512 for each mailbox and 64 for each token (ADR 0021
/// section 2.14).
#[test]
fn an_entry_of_the_table_stays_under_its_bound() {
    // A map keeps at least one of eight places free, has a power of two of them, and
    // one byte beside each: at most 16 places for 7 mailboxes.
    let place = size_of::<(MailboxId, MailboxRegistration)>() + 1;
    assert!(place * 16 <= 512 * 7, "{place}");
    assert!(size_of::<KnownToken>() <= 64);
}

#[test]
fn the_debug_text_has_no_byte_of_a_token() {
    let token = new_token().hash();
    let network = Network::with_tokens(&[token]);
    let text = format!("{:?}", network.known());
    assert_eq!(text, "KnownKeys { mailboxes: 0, tokens: 1 }");
}

#[test]
fn a_store_opened_for_the_public_network_keeps_no_table() {
    let folder = tempfile::tempdir().unwrap();
    let store = SqliteMailboxStore::open(&folder.path().join("mailboxes.db"), LIMITS).unwrap();
    assert!(store.known.is_none());
}
