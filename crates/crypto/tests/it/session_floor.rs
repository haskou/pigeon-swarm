// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor through the public API (ADR 0012 section 4 PQ-2): a stored record
//! whose current state was not established with PQXDH, or has no SPQR state, is
//! refused at import and counts as no record, so a fresh session commit replaces
//! it.
//!
//! The below-floor records are real libsignal bytes (`fixtures/session_floor/
//! generate.sh`: the commit before libsignal integrated SPQR), for the accounts of
//! the ADR 0001 section 2.4 vector seeds 1 and 2. The proof that each fixture is
//! the state it claims, and passes every other import check, is the unit test
//! `each_fixture_record_is_the_state_it_claims_and_names_the_test_accounts` in
//! `src/session/floor/tests.rs`: the pinned libsignal reads it, writes it back to
//! the same bytes and finds Alice's and Bob's identity keys in it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::mothers::doubles::MemorySessions;
use pigeon_crypto::session::provenance::SessionProvenance;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordError};
use support::{Peer, SEED_V1, SEED_V2, from_hex, import, import_row};

/// The records written by the generator, as `name = hex` lines.
const RECORDS: &str = crate::vector_files::SESSION_FLOOR_RECORDS;

/// The bytes of the generator line `name`.
fn fixture(name: &str) -> Vec<u8> {
    RECORDS
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .map_or_else(|| panic!("the fixture has a line {name}"), from_hex)
}

/// The stored form of a libsignal record of `peer`'s device: provenance byte,
/// device id, device address name, then the record (module documentation of
/// `session::record`).
fn stored_form(peer: &Peer, record: &[u8]) -> Vec<u8> {
    let address = SessionRecordAddress::of(&peer.contact).expect("address");
    let (name, _) = address.as_str().rsplit_once('.').expect("name.device id");
    let mut bytes = vec![SessionProvenance::SendReady.byte(), peer.device_id.get()];
    bytes.extend_from_slice(name.as_bytes());
    bytes.extend_from_slice(record);
    bytes
}

#[test]
fn a_stored_pre_pqxdh_record_or_one_without_spqr_is_refused_at_import() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    for name in ["pre_pqxdh.alice_record", "no_spqr.alice_record"] {
        let bytes = stored_form(&bob, &fixture(name));

        let imported = import(&alice, &bob, &bytes);

        assert!(
            matches!(imported, Err(SessionRecordError::Refused)),
            "{name}"
        );
    }
}

#[test]
fn a_session_the_pinned_libsignal_started_is_exported_imported_and_keeps_talking() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    let published = bob.publish(true);
    let (mut at_alice, mut at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    let mut table = MemorySessions::default();
    at_bob.commit_record(&mut table).expect("commits");

    let mut at_bob = import_row(&table, &bob, &alice)
        .expect("the row is read")
        .expect("a pinned record imports");
    let reply = at_bob
        .encrypt(b"reply")
        .expect("an imported pinned session encrypts");
    let read = at_alice.decrypt(&reply).expect("the peer decrypts it");

    assert_eq!(&read[..], b"reply");
}

#[test]
fn a_stored_record_below_the_floor_counts_as_no_record_on_commit() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    let published = bob.publish(false);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let mut table = MemorySessions::default();
    let address = SessionRecordAddress::of(&bob.contact).expect("address");
    table.rows.insert(
        address.as_str().to_owned(),
        stored_form(&bob, &fixture("pre_pqxdh.alice_record")),
    );

    at_alice
        .commit_record(&mut table)
        .expect("a stored record below the floor is no record: the commit replaces it");

    let replaced = table.rows[address.as_str()].clone();
    assert!(import(&alice, &bob, &replaced).is_ok());
}
