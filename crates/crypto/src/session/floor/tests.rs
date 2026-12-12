// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor with real libsignal records (ADR 0012 section 4 PQ-2).
//!
//! The below-floor records are bytes written by libsignal itself, by the commit
//! before it integrated SPQR (`tests/fixtures/session_floor/generate.sh`): the
//! pinned libsignal cannot make them. They name the accounts of the ADR 0001
//! section 2.4 vector seeds 1 (Alice) and 2 (Bob). The refusals at import and at
//! commit, which only need the public API, are in `tests/it/session_floor.rs`;
//! the floor predicate and the store refusal on records the adapter makes are
//! tested in `pigeon-keys`.

use pigeon_keys::error::KeysError;
use pigeon_keys::message::{CiphertextKind, SignalCiphertext};
use pigeon_keys::session_record::SignalSessionRecord;
use pigeon_keys::session_store::{GuardedSessionStore, SignalAddress};
use pigeon_keys::test_support::{
    SessionFlags, decrypt_without_the_floor, session_flags, start_over,
};

use super::super::fixture::{Party, clock, from_hex, receive_first, record_bytes};
use crate::address::{device_address, protocol_address};
use crate::error::CryptoError;
use crate::framing;
use crate::registration_id::RegistrationId;
use crate::session::Session;

/// The records written by the generator, as `name = hex` lines.
const RECORDS: &str = include_str!("../../../tests/fixtures/session_floor/records.txt");

/// ADR 0001 section 2.4 vector seeds 1 and 2.
const SEED_ALICE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_BOB: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The bytes of the generator line `name`.
fn fixture(name: &str) -> Vec<u8> {
    RECORDS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .map_or_else(|| panic!("the fixture has a line {name}"), from_hex)
}

fn old_record(name: &str) -> SignalSessionRecord {
    SignalSessionRecord::from_serialized(&fixture(&format!("{name}.alice_record")))
        .expect("the record is canonical")
}

/// Alice and Bob, the accounts of the fixtures.
fn parties() -> (Party, Party) {
    (Party::of(SEED_ALICE, 1), Party::of(SEED_BOB, 2))
}

/// Alice's local address and her address for Bob's device.
fn addresses(alice: &Party, bob: &Party) -> (SignalAddress, SignalAddress) {
    (
        protocol_address(alice.keys.account_id(), alice.device_id).expect("address"),
        device_address(
            bob.contact.account_id(),
            bob.contact.key(),
            bob.contact.device_id(),
        )
        .expect("address"),
    )
}

#[test]
fn each_fixture_record_is_the_state_it_claims_and_names_the_test_accounts() {
    let (alice, bob) = parties();
    for (name, version, pqxdh, spqr) in
        [("pre_pqxdh", 3, false, false), ("no_spqr", 4, true, false)]
    {
        let bytes = fixture(&format!("{name}.alice_record"));
        let record = SignalSessionRecord::from_serialized(&bytes).expect("canonical");
        assert_eq!(
            session_flags(&record).expect("reads"),
            SessionFlags {
                version,
                sender_chain: true,
                pqxdh,
                spqr,
            },
            "{name}"
        );
        assert_eq!(
            &record.serialize().expect("serializes")[..],
            &bytes[..],
            "{name} is canonical"
        );
        assert!(!record.meets_floor(), "{name} is below the floor");
        let alice_key = alice.identity.public_key().expect("public key");
        let bob_key = bob.identity.public_key().expect("public key");
        assert_eq!(
            record.local_identity_key(),
            Ok(Some(*alice_key.curve_key())),
            "{name} local identity is Alice"
        );
        assert_eq!(
            record.remote_identity_key(),
            Ok(Some(*bob_key.curve_key())),
            "{name} remote identity is Bob"
        );
    }
}

#[test]
fn a_record_below_the_floor_never_enters_the_session_store() {
    let (alice, bob) = parties();
    let (_, remote) = addresses(&alice, &bob);
    for name in ["pre_pqxdh", "no_spqr"] {
        let mut sessions = GuardedSessionStore::new();
        assert_eq!(
            sessions.store_record(&remote, &old_record(name)),
            Err(KeysError::SessionBelowFloor),
            "{name}"
        );
        assert!(
            sessions.load_record(&remote).expect("loads").is_none(),
            "{name} left no record"
        );
    }
}

#[test]
fn a_record_the_pinned_libsignal_started_is_stored() {
    let (alice, bob) = parties();
    let (_, remote) = addresses(&alice, &bob);
    let started = alice.initiate(&bob, &bob.publish(), clock());
    let record = SignalSessionRecord::from_serialized(&record_bytes(&started)).expect("reads");
    let mut sessions = GuardedSessionStore::new();
    sessions
        .store_record(&remote, &record)
        .expect("a record that meets the floor is stored");
    assert!(sessions.load_record(&remote).expect("loads").is_some());
}

#[test]
fn a_session_the_pinned_libsignal_started_meets_the_floor_on_both_sides() {
    let (alice, bob) = parties();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .expect("binds")
        .session;

    for (side, session) in [("initiator", &at_alice), ("responder", &at_bob)] {
        let record = SignalSessionRecord::from_serialized(&record_bytes(session)).expect("reads");
        assert!(record.meets_floor(), "the {side} state meets the floor");
    }
}

/// Alice holds the `old` record of Bob (a fixture below the floor); the pinned
/// libsignal then starts a new state with a pinned bundle of Bob and archives
/// the old one (the record is made on a plain store, since the guarded store
/// refuses the old record).
struct ArchivedBelowTheFloor {
    /// Alice's session, whose guarded store holds that record (its current state
    /// meets the floor, so the store takes it).
    session: Session,
    /// The same record, for the control without the floor.
    record: SignalSessionRecord,
    /// What Bob wrote under the old state and Alice has not read.
    unread: SignalCiphertext,
}

fn alice_with_an_archived_state_below_the_floor(old: &str) -> ArchivedBelowTheFloor {
    let (alice, bob) = parties();
    let (local, remote) = addresses(&alice, &bob);
    let mut session = Session::empty(
        &alice.identity,
        RegistrationId::generate().get(),
        local,
        remote.clone(),
        *bob.keys.identity_public_key(),
        clock(),
    );
    let bundle = bob.publish().bundle.public_bundle(None).expect("a bundle");
    let now = clock().now();
    let record = start_over(&old_record(old), &mut session.stores(), &bundle.bundle, now)
        .expect("the pinned libsignal starts a new state");
    assert!(
        record.meets_floor(),
        "the new current state meets the floor"
    );
    session
        .sessions
        .store_record(&remote, &record)
        .expect("a record whose current state meets the floor is stored");
    let unread = SignalCiphertext::parse(
        CiphertextKind::Ratchet,
        &fixture(&format!("{old}.bob_unread_message")),
    )
    .expect("the pinned libsignal parses the old message");
    ArchivedBelowTheFloor {
        session,
        record,
        unread,
    }
}

#[test]
fn an_archived_state_below_the_floor_is_never_used() {
    let mut held = alice_with_an_archived_state_below_the_floor("pre_pqxdh");
    let record_before = record_bytes(&held.session);
    let framed = framing::frame(&held.unread).expect("frames");

    let refused = held.session.decrypt(&framed);

    assert_eq!(
        refused.map(|plaintext| plaintext.len()),
        Err(CryptoError::SessionBelowFloor)
    );
    assert_eq!(
        record_bytes(&held.session),
        record_before,
        "the record is unchanged"
    );
    // The identity store is not read here: `IdentityKeyStore::get_identity` is
    // banned outside `keys`. `LocalIdentityStore` holds only the keys expected
    // from verified state, filled when the session was built; `save_identity`
    // and `is_trusted_identity` accept only the key expected at the address and
    // write nothing, so a refused write cannot change the store.
}

/// The same for the state started with PQXDH but without SPQR. Whether the pinned
/// libsignal refuses that archived state or the store gate does, the assertion
/// holds: no plaintext and the record stays as it was.
#[test]
fn an_archived_state_without_spqr_is_never_used() {
    let mut held = alice_with_an_archived_state_below_the_floor("no_spqr");
    let record_before = record_bytes(&held.session);
    let framed = framing::frame(&held.unread).expect("frames");

    let refused = held.session.decrypt(&framed);

    assert!(
        refused.is_err(),
        "no plaintext comes out of an archived state without SPQR"
    );
    assert_eq!(
        record_bytes(&held.session),
        record_before,
        "the record is unchanged"
    );
}

/// The control of the test above: without the floor the pinned libsignal does
/// decrypt that message, with the archived state, so the refusal is the floor and
/// not a message the pin cannot read.
#[test]
fn the_pinned_libsignal_alone_decrypts_a_message_of_an_archived_state_below_the_floor() {
    let mut held = alice_with_an_archived_state_below_the_floor("pre_pqxdh");

    let plaintext =
        decrypt_without_the_floor(&held.unread, &held.record, &mut held.session.stores())
            .expect("the archived state decrypts it");

    assert_eq!(&plaintext[..], b"second");
}
