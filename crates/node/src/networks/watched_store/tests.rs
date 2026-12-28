// SPDX-License-Identifier: AGPL-3.0-only
//! Every method of the watched store is the one of the store below, and tells the
//! health of the set when that one fails.

use std::path::PathBuf;

use pigeon_crypto::mailbox_confirm_proof::confirm_digest;
use pigeon_proto::mailbox_v1::MailboxBlobDigests;

use super::*;
use crate::{
    mailbox_v1::replay::ReplayWindow,
    registry::tests::{Owner, open},
    store::tests::{LIMITS, proof_for},
};

/// The time of the node.
const NOW_MS: u64 = 1_800_000_000_000;

/// The three ports in one bound.
trait Ports: MailboxRegistry + MailboxStore + ConfirmState {}

impl<S: MailboxRegistry + MailboxStore + ConfirmState> Ports for S {}

/// Two mailboxes, two messages for the first one, and the confirm of one of them.
struct Given {
    first: MailboxRegistration,
    second: MailboxRegistration,
    confirmed: ProvenBlob<'static>,
    waiting: ProvenBlob<'static>,
    digests: MailboxBlobDigests,
}

impl Given {
    fn new() -> Self {
        let first = Owner::new().record(1);
        let id = first.mailbox_id();
        let confirmed = ProvenBlob::new(b"one", proof_for(&id, b"one"));
        let waiting = ProvenBlob::new(b"two", proof_for(&id, b"two"));
        let digests = MailboxBlobDigests::new(vec![confirm_digest(confirmed.digest())]).unwrap();
        Self {
            first,
            second: Owner::new().record(1),
            confirmed,
            waiting,
            digests,
        }
    }
}

/// One call, with its answer as text.
type Call<'a, S> = (
    &'static str,
    Box<dyn Fn(&S) -> Result<String, StoreError> + 'a>,
);

fn call<'a, S, T: std::fmt::Debug>(
    name: &'static str,
    method: impl Fn(&S) -> Result<T, StoreError> + 'a,
) -> Call<'a, S> {
    let said = move |store: &S| method(store).map(|answer| format!("{answer:?}"));
    (name, Box::new(said))
}

/// Every method of the three ports, in an order in which each has something to say.
fn every_method<'a, S: Ports + 'a>(given: &'a Given) -> Vec<Call<'a, S>> {
    let id = given.first.mailbox_id();
    let window = ReplayWindow::default();
    let horizon = window.horizon_at(NOW_MS);
    let rules = PutRules {
        replica: false,
        horizon,
    };
    vec![
        call("register", |s: &S| s.register(&given.first, open(4))),
        call("register", |s: &S| s.register(&given.second, open(4))),
        call("registration", move |s: &S| s.registration(&id)),
        call("floor", move |s: &S| s.floor(&id)),
        call("mailbox_count", S::mailbox_count),
        call("put", move |s: &S| s.put(&id, &given.confirmed)),
        call("put_under", move |s: &S| {
            s.put_under(&id, &given.waiting, &rules)
        }),
        call("blob_count", move |s: &S| s.blob_count(&id)),
        call("check_writable", S::check_writable),
        call("apply", move |s: &S| {
            let confirm = VerifiedConfirm::new(&id, NOW_MS, &given.digests, window, NOW_MS);
            s.apply(&confirm)
        }),
        call("is_confirmed", move |s: &S| {
            s.is_confirmed(&id, given.confirmed.digest(), horizon)
        }),
        call("floor_ms", move |s: &S| s.floor_ms(&id)),
        call("get", move |s: &S| s.get(&id, 10, 100)),
        call("remove", |s: &S| s.remove(&given.second.mailbox_id())),
    ]
}

/// A store on a file of its own, which goes with the returned folder.
fn new_store() -> (tempfile::TempDir, PathBuf, SqliteMailboxStore) {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("mailboxes.db");
    let store = SqliteMailboxStore::open(&file, LIMITS).unwrap();
    (folder, file, store)
}

fn answers<S: Ports>(store: &S, given: &Given) -> Vec<(&'static str, String)> {
    every_method(given)
        .into_iter()
        .map(|(name, call)| (name, call(store).unwrap()))
        .collect()
}

#[test]
fn every_method_answers_what_the_store_below_answers() {
    let given = Given::new();
    let (_bare_folder, _, bare) = new_store();
    let (_folder, _, below) = new_store();
    let health = SetHealth::of("01ba");
    let watched = WatchedStore::new(Arc::new(below), health.clone());

    assert_eq!(answers(&watched, &given), answers(&bare, &given));
    assert!(!health.is_closed());
}

#[test]
fn every_method_hands_on_a_damage_and_closes_the_set() {
    let given = Given::new();
    let (_folder, file, below) = new_store();
    let below = Arc::new(below);
    answers(below.as_ref(), &given);
    // Garbage from the counter of changes on, which every reader compares first.
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[24..].fill(0xa5);
    std::fs::write(&file, bytes).unwrap();

    for (name, call) in every_method(&given) {
        let health = SetHealth::of("01ba");
        let watched = WatchedStore::new(Arc::clone(&below), health.clone());
        let answer = call(&watched);
        assert!(answer.is_err(), "{name}: {answer:?}");
        assert!(health.is_closed(), "{name}: {answer:?}");
    }
}
