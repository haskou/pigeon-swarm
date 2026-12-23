// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests of a real profile (ADR 0014 section 2.6.2, ADR 0021 section 2.7): the
//! profile holds at most the cap of contacts that never became correspondents, and the commit of
//! a new one evicts the request first seen longest ago, with everything the profile kept for it.
//! Real profiles, real sessions, real signed records; every test that needs a small cap lowers it
//! with the test-only override (`lower_request_cap`), and the one test of the full cap is below.
//!
//! The modules: `flood` (the cap and the eviction), `bounds` (the bytes and the base keys one
//! request may hold), `established` (the byte bound on a ratchet message), `replay` (a message
//! that arrives again after its request was evicted), `user` (the user's own delete and accept),
//! `delete` (the delete of a request the user chose, and what it leaves for a copy that arrives
//! later) and `strangers` (the setting that refuses first messages of strangers).

use std::cell::Cell;

use pigeon_core::message_requests::RequestCap;
use pigeon_crypto::{account::AccountId, hex};
use pigeon_platform::clock::ManualClock;
use pigeon_store::{
    message_requests::{self, RequestHead},
    sessions,
};

use super::*;

mod bounds;
mod delete;
mod established;
mod flood;
mod replay;
mod strangers;
mod user;

/// The first second of the clock of the tests.
const BASE_SECONDS: u64 = 500_000 * 3600;

/// A receiver whose wall clock the test moves: the first-seen time of a request is that clock at
/// the commit that wrote it.
struct Bob {
    receiver: Receiver,
    clock: ManualClock,
    elapsed: Cell<u64>,
}

impl std::ops::Deref for Bob {
    type Target = Receiver;

    fn deref(&self) -> &Receiver {
        &self.receiver
    }
}

/// A receiver with `batch_size` one-time prekeys whose clock stands at the first second.
fn bob(batch_size: usize) -> Bob {
    let clock = ManualClock::at_unix_secs(BASE_SECONDS);
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    Bob {
        receiver: receiver_in(batch_size, 1, &environment),
        clock,
        elapsed: Cell::new(0),
    }
}

/// `message` opened by `bob` when his clock shows `seconds` after the first second.
fn open_at(bob: &Bob, message: &[u8], seconds: u64) -> Result<Received, ReceiveError> {
    let moved = seconds
        .checked_sub(bob.elapsed.get())
        .expect("the clock only moves forward");
    bob.clock.advance(Duration::from_secs(moved));
    bob.elapsed.set(seconds);
    bob.profile
        .inbox(clock())
        .open(&bob.device.account, message)
}

/// The unix seconds `seconds` after the first second.
const fn at(seconds: u64) -> u64 {
    BASE_SECONDS + seconds
}

/// The stranger numbered `number`: its own account.
fn stranger(number: usize) -> Sender {
    sender(&format!("stranger{number}"))
}

/// `sender`'s first message, with the one-time prekey `index` of the published batch, opened by
/// `bob` at `seconds`; the message is accepted.
fn arrives(bob: &Bob, from: &Sender, index: usize, seconds: u64) {
    let message = bob.first_message_from(from, index, b"may I write to you?");
    let opened = open_at(bob, &message, seconds);
    assert_eq!(opened.unwrap().as_slice(), b"may I write to you?");
}

/// The hex digits that end the record names of `account`.
fn digits(from: &Sender) -> String {
    hex::encode(from.account_id().as_bytes())
}

fn head_name(from: &Sender) -> String {
    format!("message-request.v1.a.{}", digits(from))
}

fn list_name(from: &Sender) -> String {
    format!("seen-base-key.list.v1.{}", digits(from))
}

/// How many message requests `bob` holds.
fn request_count(bob: &Receiver) -> usize {
    bob.profile
        .database
        .names_with_prefix("message-request.v1.a.")
        .unwrap()
        .len()
}

fn holds_request(bob: &Receiver, from: &Sender) -> bool {
    bob.profile
        .database
        .get(&head_name(from))
        .unwrap()
        .is_some()
}

fn holds_contact(bob: &Receiver, from: &Sender) -> bool {
    bob.contact_of(from).is_some()
}

/// The bytes of the session rows `bob` holds for `from`.
fn session_bytes(bob: &Receiver, from: &Sender) -> u64 {
    let account: AccountId = from.account_id();
    bob.profile
        .database
        .transaction(|transaction| sessions::account_bytes_in(transaction, &account))
        .unwrap()
}

/// The rows of the outbox that name `from`, in every state.
fn outbox_rows(bob: &Receiver, from: &Sender) -> usize {
    let digits = digits(from);
    [
        "outbox.q.v1.",
        "outbox.p.v1.",
        "outbox.s.v1.",
        "outbox.t.v1.",
    ]
    .iter()
    .flat_map(|prefix| bob.profile.database.names_with_prefix(prefix).unwrap())
    .filter(|name| name.contains(&digits))
    .count()
}

/// The seen-base-key rows of the profile.
fn seen_base_key_rows(bob: &Receiver) -> usize {
    bob.profile
        .database
        .names_with_prefix("seen-base-key.v1.")
        .unwrap()
        .len()
}

/// The head of the request of `from`, read back.
fn head_of(bob: &Receiver, from: &Sender) -> Option<RequestHead> {
    let account = *from.account_id().as_bytes();
    bob.profile
        .database
        .transaction(|transaction| message_requests::head_in(transaction, &account))
        .unwrap()
}

/// Every row of the database, name and value: compared whole to prove that a refusal stored
/// nothing.
fn every_row(bob: &Receiver) -> Vec<(String, Vec<u8>)> {
    let database = &bob.profile.database;
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// A profile that was not given a lowered cap holds the full one: the override is the only way
/// below it and it lives in the test of the thread that sets it.
#[test]
fn a_profile_that_was_given_no_override_holds_the_full_cap() {
    assert_eq!(super::super::super::store::request_cap(), RequestCap::FULL);
    let lowered = lower_request_cap(4);
    assert_eq!(
        super::super::super::store::request_cap(),
        RequestCap::lowered(4).unwrap()
    );
    drop(lowered);
    assert_eq!(super::super::super::store::request_cap(), RequestCap::FULL);
}
