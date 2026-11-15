// SPDX-License-Identifier: AGPL-3.0-only
//! The session floor through the public API (ADR 0012 section 4 PQ-2;
//! SL-HOLD-PS260 re-check 2, cases C1, C2, C5 and C6): a stored record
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
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::HashMap;

use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::provenance::SessionProvenance;
use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordError, SessionRecordStore,
    SessionStoreFailure,
};
use support::{Peer, SEED_V1, SEED_V2, clock, from_hex};
use zeroize::Zeroizing;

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

/// `owner` imports a stored record of `peer`'s device.
fn import_record(
    owner: &Peer,
    peer: &Peer,
    record: ExportedSessionRecord,
) -> Result<Session, SessionRecordError> {
    Session::import_record(
        &owner.identity,
        &owner.keys,
        owner.device_id,
        RegistrationId::generate(),
        &peer.peer(),
        record,
        clock(),
    )
}

/// `owner` imports the row of `peer` from bytes.
fn import(owner: &Peer, peer: &Peer, bytes: Vec<u8>) -> Result<Session, SessionRecordError> {
    import_record(
        owner,
        peer,
        ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes)),
    )
}

/// The sessions table of one device: one row per address.
#[derive(Default)]
struct Table {
    rows: HashMap<String, Vec<u8>>,
}

impl SessionRecordStore for Table {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        Ok(self
            .rows
            .get(address.as_str())
            .map(|bytes| ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes.clone()))))
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        self.rows
            .insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

#[test]
fn a_stored_pre_pqxdh_record_is_refused_at_import() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    let bytes = stored_form(&bob, &fixture("pre_pqxdh.alice_record"));

    let imported = import(&alice, &bob, bytes);

    assert!(matches!(imported, Err(SessionRecordError::Refused)));
}

#[test]
fn a_record_without_spqr_is_refused_at_import() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    let bytes = stored_form(&bob, &fixture("no_spqr.alice_record"));

    let imported = import(&alice, &bob, bytes);

    assert!(matches!(imported, Err(SessionRecordError::Refused)));
}

#[test]
fn a_session_the_pinned_libsignal_started_is_exported_imported_and_keeps_talking() {
    let (alice, bob) = (Peer::of(SEED_V1, 1), Peer::of(SEED_V2, 2));
    let published = bob.publish(true);
    let (mut at_alice, at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    let exported = at_bob.export_record().expect("exports");

    let mut at_bob = import_record(&bob, &alice, exported).expect("a pinned record imports");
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
    let mut table = Table::default();
    let address = SessionRecordAddress::of(&bob.contact).expect("address");
    table.rows.insert(
        address.as_str().to_owned(),
        stored_form(&bob, &fixture("pre_pqxdh.alice_record")),
    );

    at_alice
        .commit_record(&mut table)
        .expect("a stored record below the floor is no record: the commit replaces it");

    let replaced = table.rows[address.as_str()].clone();
    assert!(import(&alice, &bob, replaced).is_ok());
}
