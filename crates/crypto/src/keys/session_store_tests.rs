// SPDX-License-Identifier: AGPL-3.0-only
//! The session stores of the adapter with real libsignal records: the gate of
//! the session store, the one-call methods of the prekey stores and the calls
//! libsignal makes through their traits.

use libsignal_protocol::{
    GenericSignedPreKey as _, KyberPreKeyStore, PreKeyStore, SessionRecord, SessionStore,
    SignedPreKeyStore,
};
use pigeon_crypto_base::device::DeviceId;

use super::ids::PrekeyTimestamp;
use super::records::{kyber_pre_key_record, pre_key_record, signed_pre_key_record};
use super::session_record::{SenderChain, SignalSessionRecord};
use super::session_store::{
    GuardedSessionStore, RecordGate, SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys,
    SignalAddress,
};
use super::signal_error::map_protocol_error;
use super::test_support::real_curve_public_key;
use super::{SIGNATURE_LEN, generate_kem_pair, generate_pair};
use crate::address::protocol_address;
use crate::error::CryptoError;
use crate::hex;
use crate::mothers;
use crate::ready::run_ready;

/// A gate that admits every record.
struct AdmitAll;

impl RecordGate for AdmitAll {
    fn admits(_record: &impl SenderChain) -> bool {
        true
    }
}

/// A gate that admits no record.
struct AdmitNone;

impl RecordGate for AdmitNone {
    fn admits(_record: &impl SenderChain) -> bool {
        false
    }
}

fn address(device: u8) -> SignalAddress {
    let account = *mothers::account_keys_a().expect("keys").account_id();
    protocol_address(&account, DeviceId::new(device).expect("valid id")).expect("address")
}

fn fresh_record() -> SignalSessionRecord {
    let bytes = SessionRecord::new_fresh().serialize().expect("serializes");
    SignalSessionRecord::from_serialized(&bytes).expect("canonical")
}

#[test]
fn an_address_names_its_account_and_its_device_id() {
    let account = *mothers::account_keys_a().expect("keys").account_id();
    let third = address(3);
    assert_eq!(third.name(), hex::encode(account.as_bytes()));
    assert_eq!(third.device_id(), 3);
    assert!(third != address(4));
}

#[test]
fn a_store_writes_a_record_its_gate_admits() {
    let mut store = GuardedSessionStore::<AdmitAll>::new();
    assert!(store.load_record(&address(1)).expect("loads").is_none());
    store
        .store_record(&address(1), &fresh_record())
        .expect("admitted");
    assert!(store.load_record(&address(1)).expect("loads").is_some());
    assert!(store.load_record(&address(2)).expect("loads").is_none());
}

#[test]
fn a_store_writes_nothing_its_gate_refuses_and_names_the_floor() {
    let mut store = GuardedSessionStore::<AdmitNone>::new();
    assert_eq!(
        store.store_record(&address(1), &fresh_record()).err(),
        Some(CryptoError::Internal)
    );
    let refused = run_ready(store.store_session(&address(1), &SessionRecord::new_fresh()))
        .expect("ready")
        .expect_err("refused");
    assert_eq!(map_protocol_error(&refused), CryptoError::SessionBelowFloor);
    assert!(store.load_record(&address(1)).expect("loads").is_none());
}

#[test]
fn a_one_time_prekey_is_held_until_libsignal_removes_it() {
    let (public, private) = generate_pair().expect("pair");
    let record = pre_key_record(7.into(), &public, &private).expect("record");
    let mut store = SessionPreKeys::default();
    assert!(!store.holds(7).expect("answers"));
    store.save(7.into(), &public, &private).expect("saved");
    assert!(store.holds(7).expect("answers"));
    assert!(!store.holds(8).expect("answers"));
    let held = run_ready(store.get_pre_key(7.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());
    run_ready(store.remove_pre_key(7.into()))
        .expect("ready")
        .expect("removed");
    assert!(!store.holds(7).expect("answers"));
}

#[test]
fn a_signed_prekey_is_read_back_as_saved() {
    let (public, private) = generate_pair().expect("pair");
    let created = PrekeyTimestamp::from_epoch_millis(1);
    let record = signed_pre_key_record(5.into(), created, &public, &private, &[0; SIGNATURE_LEN])
        .expect("record");
    let mut store = SessionSignedPreKeys::default();
    assert!(
        run_ready(store.get_signed_pre_key(5.into()))
            .expect("ready")
            .is_err()
    );
    store
        .save(5.into(), created, &public, &private, &[0; SIGNATURE_LEN])
        .expect("saved");
    let held = run_ready(store.get_signed_pre_key(5.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());
}

#[test]
fn a_kyber_prekey_is_read_back_and_refuses_a_base_key_marked_twice() {
    let (public, secret) = generate_kem_pair().expect("pair");
    let created = PrekeyTimestamp::from_epoch_millis(1);
    let record = kyber_pre_key_record(9.into(), created, &public, &secret, &[0; SIGNATURE_LEN])
        .expect("record");
    let mut store = SessionKyberPreKeys::default();
    store
        .save(9.into(), created, &public, &secret, &[0; SIGNATURE_LEN])
        .expect("saved");
    let held = run_ready(store.get_kyber_pre_key(9.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());

    let base_key = real_curve_public_key().to_libsignal_key().expect("key");
    let mut mark = || run_ready(store.mark_kyber_pre_key_used(9.into(), 5.into(), &base_key));
    assert!(mark().expect("ready").is_ok(), "first use");
    assert!(mark().expect("ready").is_err(), "a base key used twice");
}
