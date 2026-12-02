// SPDX-License-Identifier: AGPL-3.0-only
//! What the public API cannot reach: the field bound of the zeroize marker and
//! the second lock of the secret exits. The integration tests of the record are
//! in `tests/it/session_record.rs`. Real libsignal sessions, no doubles.

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::mothers;
use crate::secret_payload::SecretPayload;
use crate::session::binding::BindingError;
use crate::session::fixture::{Party, SEED_A, SEED_B, SEED_C, clock, receive_first};
use crate::session::provenance::{Provenance, SessionProvenance};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// The `ZeroizeOnDrop` marker on the record is hand-written, so this binds the
/// field type: if the field stops being a `Zeroizing` buffer this does not
/// compile.
#[test]
fn an_exported_record_wipes_its_bytes_on_drop() {
    const _: fn(ExportedSessionRecord) -> Zeroizing<Vec<u8>> =
        |ExportedSessionRecord { bytes }| bytes;
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    assert_zeroize_on_drop::<ExportedSessionRecord>();
}

/// The same bound for the copy a session keeps to compare against.
#[test]
fn the_snapshot_of_a_stored_record_wipes_its_bytes_on_drop() {
    const _: fn(StoredSnapshot) -> Option<Zeroizing<Vec<u8>>> = |StoredSnapshot(inner)| inner;
}

#[test]
fn a_record_starts_with_its_provenance_byte_and_its_address_field() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let session = alice.initiate(&bob, &bob.publish(), clock());
    let record = session.export_record().expect("exports");
    assert_eq!(record.bytes[0], 0x02);
    assert_eq!(record.bytes[1], 2);
    assert_eq!(
        &record.bytes[2..2 + ADDRESS_NAME_BYTES],
        session.remote.name().as_bytes()
    );
    assert!(record.bytes.len() > 1 + ADDRESS_FIELD_BYTES);
}

#[test]
fn the_export_of_a_record_is_allocated_once_at_its_final_size() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let session = alice.initiate(&bob, &bob.publish(), clock());
    let record = session.export_record().expect("exports");
    assert_eq!(record.bytes.len(), record.bytes.capacity());
}

/// No route makes a state started here `0x01`; the second lock of
/// `seal_first_message` holds if one ever appears.
#[test]
fn a_first_message_exit_refuses_a_session_that_is_not_send_ready() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    session.provenance = Provenance::bound_not_confirmed();
    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .expect("binding");
    let payload = SecretPayload::with_capacity(16).expect("payload");
    assert_eq!(
        payload.seal_first_message(pending).err(),
        Some(BindingError::Crypto(CryptoError::SessionNotSendReady))
    );
}

/// The address of a session and the identity of its record agree in every
/// session the public API can make; the second check of the confirmation holds
/// if they ever do not.
#[test]
fn a_record_of_another_account_under_the_right_address_is_not_confirmed() {
    let (alice, bob, carol) = (
        Party::of(SEED_A, 1),
        Party::of(SEED_B, 2),
        Party::of(SEED_C, 3),
    );
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .expect("binds")
        .session;
    let at_alice_for_carol = alice.initiate(&carol, &carol.publish(), clock());
    let foreign = run_ready(
        at_alice_for_carol
            .sessions
            .load_session(&at_alice_for_carol.remote),
    )
    .expect("ready")
    .expect("store works")
    .expect("a record");
    let other_identity = run_ready(at_bob.sessions.store_session(&at_bob.remote, &foreign));
    other_identity.expect("ready").expect("stored");

    assert_eq!(
        at_bob.confirm_send_ready(&alice.peer()),
        Err(SessionRecordError::DeviceMismatch)
    );
}

#[test]
fn a_session_with_no_state_cannot_be_confirmed() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let mut waiting = bob.accepted_from(&alice, &bob.publish().private);

    assert_eq!(
        waiting.confirm_send_ready(&alice.peer()),
        Err(SessionRecordError::NoSessionState)
    );
    assert_eq!(waiting.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn a_session_with_no_state_exports_nothing() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let waiting = bob.accepted_from(&alice, &bob.publish().private);

    assert_eq!(
        waiting.export_record().err(),
        Some(SessionRecordError::NotExportable)
    );
}

#[test]
fn a_stored_record_of_a_device_is_keyed_by_its_address() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let session = alice.initiate(&bob, &bob.publish(), clock());
    let key = SessionRecordAddress::of(&bob.contact).expect("address");
    assert_eq!(
        key.as_str(),
        format!("{}.{}", session.remote.name(), session.remote.device_id())
    );
}

/// `archive_current_state` is public at the pinned libsignal (`b2a5c30`): a record
/// that holds only archived states has nothing to send or decrypt on as current.
#[test]
fn import_refuses_a_record_with_archived_states_and_no_current_state() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let started = alice.initiate(&bob, &bob.publish(), clock());
    let mut record = run_ready(started.sessions.load_session(&started.remote))
        .expect("ready")
        .expect("store works")
        .expect("a record");
    record.archive_current_state().expect("archives");
    let exported = started.export_record().expect("exports");
    let mut bytes = Zeroizing::new(exported.bytes[..=ADDRESS_FIELD_BYTES].to_vec());
    bytes.extend_from_slice(&record.serialize().expect("serializes"));

    let refused = Session::import_record(
        &alice.identity,
        &alice.keys,
        alice.device_id,
        RegistrationId::generate(),
        &bob.peer(),
        ExportedSessionRecord::from_stored_bytes(bytes),
        clock(),
    );

    assert_eq!(refused.err(), Some(SessionRecordError::Refused));
}

/// `owner` imports `bytes` as the stored record of `peer`'s device.
fn import_as(owner: &Party, peer: &Party, bytes: Vec<u8>) -> Result<Session, SessionRecordError> {
    Session::import_record(
        &owner.identity,
        &owner.keys,
        owner.device_id,
        RegistrationId::generate(),
        &peer.peer(),
        ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes)),
        clock(),
    )
}

/// Byte equality with the peer's verified key, not a hash against the address:
/// a record of Alice's session with Carol, under the provenance byte and the
/// address field of her row for Bob, holds Alice's key (the local half passes)
/// and Carol's key where Bob's must be.
#[test]
fn an_imported_record_whose_remote_identity_is_not_the_peers_verified_key_is_refused() {
    let (alice, bob, carol) = (
        Party::of(mothers::provisioning_a(), 1),
        Party::of(mothers::provisioning_b(), 2),
        Party::of(mothers::provisioning_c(), 3),
    );
    let at_alice_for_bob = alice.initiate(&bob, &bob.publish(), clock());
    let at_alice_for_carol = alice.initiate(&carol, &carol.publish(), clock());
    let row_for_bob = at_alice_for_bob.export_record().expect("exports");
    let carols = run_ready(
        at_alice_for_carol
            .sessions
            .load_session(&at_alice_for_carol.remote),
    )
    .expect("ready")
    .expect("store works")
    .expect("a record");
    let mut swapped = row_for_bob.bytes[..=ADDRESS_FIELD_BYTES].to_vec();
    swapped.extend_from_slice(&carols.serialize().expect("serializes"));

    assert_eq!(
        import_as(&alice, &bob, swapped).err(),
        Some(SessionRecordError::Refused)
    );
    // Control: the row as exported imports.
    assert!(import_as(&alice, &bob, row_for_bob.bytes.to_vec()).is_ok());
}

/// The other half: Carol's row for Bob has the address field of Bob's device
/// and Bob's key (the remote half passes), but its local identity is Carol's,
/// so it is no record of Alice's.
#[test]
fn an_imported_record_whose_local_identity_is_not_this_accounts_key_is_refused() {
    let (alice, bob, carol) = (
        Party::of(mothers::provisioning_a(), 1),
        Party::of(mothers::provisioning_b(), 2),
        Party::of(mothers::provisioning_c(), 3),
    );
    let carols_row = carol
        .initiate(&bob, &bob.publish(), clock())
        .export_record()
        .expect("exports");
    let alices_row = alice
        .initiate(&bob, &bob.publish(), clock())
        .export_record()
        .expect("exports");
    assert_eq!(
        carols_row.bytes[..=ADDRESS_FIELD_BYTES],
        alices_row.bytes[..=ADDRESS_FIELD_BYTES]
    );

    assert_eq!(
        import_as(&alice, &bob, carols_row.bytes.to_vec()).err(),
        Some(SessionRecordError::Refused)
    );
    // Control: Carol imports her own row.
    assert!(import_as(&carol, &bob, carols_row.bytes.to_vec()).is_ok());
}
