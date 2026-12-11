// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor with real libsignal records (ADR 0012 section 4 PQ-2).
//!
//! The below-floor records are bytes written by libsignal itself, by the commit
//! before it integrated SPQR (`tests/fixtures/session_floor/generate.sh`): the
//! pinned libsignal cannot make them. They name the accounts of the ADR 0001
//! section 2.4 vector seeds 1 (Alice) and 2 (Bob). The refusals at import and at
//! commit, which only need the public API, are in `tests/it/session_floor.rs`.

use std::time::SystemTime;

use libsignal_protocol::{
    CiphertextMessage, InMemSessionStore, ProtocolAddress, SessionRecord, SessionStore,
    SessionUsabilityRequirements, SignalMessage, SignalProtocolError, message_decrypt,
    process_prekey_bundle,
};

use super::super::addressing::GuardedSessions;
use super::super::fixture::{Party, clock, from_hex, receive_first, record_bytes};
use super::{FLOOR, meets};
use crate::address::{device_address, protocol_address};
use crate::error::CryptoError;
use crate::framing;
use crate::keys::session_store::SignalAddress;
use crate::keys::signal_error::map_protocol_error;
use crate::keys::test_support::{ciphertext_of, libsignal_bundle};
use crate::random::AbortingRng;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;
use crate::session::Session;
use zeroize::Zeroizing;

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

fn old_record(name: &str) -> SessionRecord {
    SessionRecord::deserialize(&fixture(&format!("{name}.alice_record")))
        .expect("the pinned libsignal reads the record")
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
        let record = SessionRecord::deserialize(&bytes).expect("the pinned libsignal reads it");
        let usable = |requirements| {
            record
                .has_usable_sender_chain(SystemTime::UNIX_EPOCH, requirements)
                .expect("reads")
        };

        assert_eq!(
            record.session_version().expect("version"),
            version,
            "{name}"
        );
        assert_eq!(
            record.serialize().expect("serializes"),
            bytes,
            "{name} is canonical"
        );
        assert!(
            usable(SessionUsabilityRequirements::empty()),
            "{name} has a sender chain"
        );
        assert_eq!(
            usable(SessionUsabilityRequirements::EstablishedWithPqxdh),
            pqxdh,
            "{name}"
        );
        assert_eq!(usable(SessionUsabilityRequirements::Spqr), spqr, "{name}");
        assert!(!usable(FLOOR), "{name} is below the floor");
        let local = record.local_identity_key_bytes().expect("local identity");
        let remote = record
            .remote_identity_key_bytes()
            .expect("remote identity")
            .expect("a remote identity");
        assert_eq!(
            &local[..],
            &alice.identity.public_key().expect("public key").serialize()[..],
            "{name} local identity is Alice"
        );
        assert_eq!(
            &remote[..],
            &bob.identity.public_key().expect("public key").serialize()[..],
            "{name} remote identity is Bob"
        );
    }
}

#[test]
fn a_record_below_the_floor_never_enters_the_session_store() {
    let (alice, bob) = parties();
    let (_, remote) = addresses(&alice, &bob);
    for name in ["pre_pqxdh", "no_spqr"] {
        let mut sessions = GuardedSessions::new();

        let refused = run_ready(sessions.store_session(&remote, &old_record(name))).expect("ready");

        assert_eq!(
            refused.map_err(|error| map_protocol_error(&error)),
            Err(CryptoError::SessionBelowFloor),
            "{name}"
        );
        let stored = run_ready(sessions.load_session(&remote))
            .expect("ready")
            .expect("loads");
        assert!(stored.is_none(), "{name} left no record");
    }
}

/// The flags themselves: a pre-PQXDH record has no SPQR state either, so no real
/// record tells a floor of `Spqr` alone from the full floor by behaviour.
#[test]
fn the_floor_names_both_flags() {
    assert!(FLOOR.contains(SessionUsabilityRequirements::EstablishedWithPqxdh));
    assert!(FLOOR.contains(SessionUsabilityRequirements::Spqr));
    assert!(!FLOOR.contains(SessionUsabilityRequirements::NotStale));
}

#[test]
fn a_record_the_pinned_libsignal_started_is_stored() {
    let (alice, bob) = parties();
    let (_, remote) = addresses(&alice, &bob);
    let started = alice.initiate(&bob, &bob.publish(), clock());
    let record = SessionRecord::deserialize(&record_bytes(&started)).expect("reads");
    let mut sessions = GuardedSessions::new();

    run_ready(sessions.store_session(&remote, &record))
        .expect("ready")
        .expect("a record that meets the floor is stored");

    let stored = run_ready(sessions.load_session(&remote))
        .expect("ready")
        .expect("loads");
    assert!(stored.is_some());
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
        let record = SessionRecord::deserialize(&record_bytes(session)).expect("reads");
        assert!(meets(&record), "the {side} state meets the floor");
    }
}

/// Alice holds the `old` record of Bob (a fixture below the floor); the pinned libsignal then starts a new
/// state with a pinned bundle of Bob and archives the old one (the record is made
/// in a plain libsignal store, since the guarded store refuses the old record).
struct ArchivedBelowTheFloor {
    /// Alice's session, whose guarded store holds that record (its current state
    /// meets the floor, so the store takes it).
    session: Session,
    /// The same record in a copy, for the control without the floor.
    record: SessionRecord,
    /// What Bob wrote under the old state and Alice has not read.
    unread: CiphertextMessage,
    local: ProtocolAddress,
    remote: ProtocolAddress,
}

fn alice_with_an_archived_state_below_the_floor(old: &str) -> ArchivedBelowTheFloor {
    let (alice, bob) = parties();
    let (local, remote) = addresses(&alice, &bob);
    let mut session = Session::empty(
        &alice.identity,
        RegistrationId::generate().get(),
        local.clone(),
        remote.clone(),
        *bob.keys.identity_public_key(),
        clock(),
    );
    let mut plain = InMemSessionStore::new();
    run_ready(plain.store_session(&remote, &old_record(old)))
        .expect("ready")
        .expect("the plain store takes any record");
    let bundle = bob.publish().bundle.public_bundle(None).expect("a bundle");
    run_ready(process_prekey_bundle(
        &remote,
        &local,
        &mut plain,
        &mut session.identity,
        libsignal_bundle(&bundle.bundle),
        clock().now(),
        &mut AbortingRng,
    ))
    .expect("ready")
    .expect("the pinned libsignal starts a new state");
    let record = run_ready(plain.load_session(&remote))
        .expect("ready")
        .expect("loads")
        .expect("a record");
    assert!(meets(&record), "the new current state meets the floor");
    run_ready(session.sessions.store_session(&remote, &record))
        .expect("ready")
        .expect("a record whose current state meets the floor is stored");
    let unread = CiphertextMessage::SignalMessage(
        SignalMessage::try_from(fixture(&format!("{old}.bob_unread_message")).as_slice())
            .expect("the pinned libsignal parses the old message"),
    );
    ArchivedBelowTheFloor {
        session,
        record,
        unread,
        local: ProtocolAddress::clone(&local),
        remote: ProtocolAddress::clone(&remote),
    }
}

#[test]
fn an_archived_state_below_the_floor_is_never_used() {
    let mut held = alice_with_an_archived_state_below_the_floor("pre_pqxdh");
    let record_before = record_bytes(&held.session);
    let framed = framing::frame(&ciphertext_of(held.unread.clone())).expect("frames");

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
    let framed = framing::frame(&ciphertext_of(held.unread.clone())).expect("frames");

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

/// The pinned libsignal's `message_decrypt` over `plain`, a store with no floor
/// gate: the control of the tests above, so the one call of the crate that
/// skips the gate on purpose. It is a pinned row of
/// `tools/guards/keylint/suppression-sites.txt`.
async fn decrypt_without_the_floor(
    held: &mut ArchivedBelowTheFloor,
    plain: &mut InMemSessionStore,
) -> Result<Zeroizing<Vec<u8>>, SignalProtocolError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the control that decrypts on a plain store, to show the refusal is the floor (ADR 0001 section 2.7 rule 5)"
    )]
    let plaintext = Zeroizing::new(
        message_decrypt(
            &held.unread,
            &held.remote,
            &held.local,
            plain,
            &mut held.session.identity,
            &mut held.session.pre_keys,
            &held.session.signed_pre_keys,
            &mut held.session.kyber_pre_keys,
            &mut AbortingRng,
        )
        .await?,
    );
    Ok(plaintext)
}

/// The control of the test above: without the floor the pinned libsignal does
/// decrypt that message, with the archived state, so the refusal is the floor and
/// not a message the pin cannot read.
#[test]
fn the_pinned_libsignal_alone_decrypts_a_message_of_an_archived_state_below_the_floor() {
    let mut held = alice_with_an_archived_state_below_the_floor("pre_pqxdh");
    let mut plain = InMemSessionStore::new();
    run_ready(plain.store_session(&held.remote, &held.record))
        .expect("ready")
        .expect("the plain store takes any record");

    let plaintext = run_ready(decrypt_without_the_floor(&mut held, &mut plain))
        .expect("ready")
        .expect("the archived state decrypts it");

    assert_eq!(&plaintext[..], b"second");
}
