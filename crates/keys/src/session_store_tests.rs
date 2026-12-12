// SPDX-License-Identifier: AGPL-3.0-only
//! The session stores of the adapter with real libsignal records and a real
//! session between two parties: the floor of the session store, the one-call
//! methods of the prekey stores, the session cipher and the one decrypt.

use libsignal_protocol::{GenericSignedPreKey as _, SessionRecord, SessionUsabilityRequirements};
use pigeon_crypto_base::device::DeviceId;
use zeroize::Zeroizing;

use crate::bundle::{self, KyberPart};
use crate::curve::{CurvePublicKey, SIGNATURE_LEN, generate_pair};
use crate::error::{KeysError, PublicKeyError};
use crate::ids::PrekeyTimestamp;
use crate::kyber_store::{HeldKyberPreKeys, MarkCheck};
use crate::message::{CiphertextKind, SignalCiphertext};
use crate::ready::run_ready;
use crate::records::{kyber_pre_key_record, pre_key_record, signed_pre_key_record};
use crate::session_pair::{Pair, address, first_message, identity, now, pair};
use crate::session_record::{FLOOR, SignalSessionRecord};
use crate::session_store::{
    GuardedSessionStore, NAME_SEPARATOR, SessionKyberPreKeys, SessionPreKeys, SessionSignedPreKeys,
    SignalAddress, is_sha256_hex,
};
use crate::signal_error::map_protocol_error;
use crate::{decrypt, session_cipher};
use pigeon_crypto_primitives::random::AbortingRng;

fn fresh_record() -> SignalSessionRecord {
    let bytes = SessionRecord::new_fresh().serialize().expect("serializes");
    SignalSessionRecord::from_serialized(&bytes).expect("canonical")
}

/// A check that records the base keys it is handed and answers `answer`.
struct Recorder {
    answer: bool,
    handed: Vec<Result<CurvePublicKey, PublicKeyError>>,
}

impl MarkCheck for Recorder {
    fn accept(
        &mut self,
        _signed_prekey_id: u32,
        _kyber_prekey_id: u32,
        base_key: Result<CurvePublicKey, PublicKeyError>,
    ) -> bool {
        self.handed.push(base_key);
        self.answer
    }
}

/// Bob's Kyber prekey in a checked store of a first-message open.
fn checked_kyber(pair: &mut Pair, answer: bool) -> HeldKyberPreKeys<Recorder> {
    let mut rng = AbortingRng;
    let (public, secret) = crate::kem::generate_pair(&mut rng).expect("kem pair");
    let signature = pair
        .bob_identity
        .sign(public.as_bytes(), &mut rng)
        .expect("signed");
    pair.bundle.kyber = KyberPart {
        id: 6,
        key: public.clone(),
        signature,
    };
    let mut store = HeldKyberPreKeys::new(Recorder {
        answer,
        handed: Vec::new(),
    });
    store
        .hold(
            6.into(),
            PrekeyTimestamp::from_epoch_millis(1),
            &public,
            &secret,
            &signature,
        )
        .expect("held");
    store
}

#[test]
fn an_address_names_its_account_and_its_device_id() {
    let third = address('a', 3);
    assert_eq!(third.name(), "a".repeat(64));
    assert_eq!(third.device_id(), 3);
    assert!(third != address('a', 4));
    assert!(third.same_account_as(&address('a', 4)));
    assert!(!third.same_account_as(&address('b', 3)));
}

#[test]
fn the_account_rule_reads_both_name_forms_and_nothing_else() {
    let device = DeviceId::new(1).expect("valid");
    let named = |name: String| SignalAddress::new(name, device).expect("address");
    let account = "c".repeat(64);
    let device_part = "d".repeat(64);
    let long_form = named(format!("{account}{NAME_SEPARATOR}{device_part}"));
    assert!(named(account.clone()).same_account_as(&long_form));
    for malformed in [
        format!("{account}{NAME_SEPARATOR}"),
        format!("{account}{NAME_SEPARATOR}{}", "d".repeat(63)),
        format!("{account}{NAME_SEPARATOR}{device_part}{NAME_SEPARATOR}{device_part}"),
        format!("{account}{NAME_SEPARATOR}{}", "d".repeat(65)),
        format!("{account}{NAME_SEPARATOR}{}", "D".repeat(64)),
        format!("{account}:{device_part}"),
        format!("{account}a"),
        "C".repeat(64),
        "c".repeat(65),
        "c".repeat(63),
        "g".repeat(64),
    ] {
        let malformed = named(malformed);
        assert!(!malformed.same_account_as(&long_form));
        assert!(!long_form.same_account_as(&malformed));
        assert!(!malformed.same_account_as(&malformed));
    }
    assert!(is_sha256_hex(&"0123456789abcdef".repeat(4)));
    assert!(!is_sha256_hex(&"0123456789abcdeF".repeat(4)));
    assert!(!is_sha256_hex(&"0".repeat(63)));
}

#[test]
fn the_floor_names_both_flags() {
    assert!(FLOOR.contains(SessionUsabilityRequirements::EstablishedWithPqxdh));
    assert!(FLOOR.contains(SessionUsabilityRequirements::Spqr));
    assert!(!FLOOR.contains(SessionUsabilityRequirements::NotStale));
}

#[test]
fn a_store_writes_nothing_below_the_floor_and_names_the_floor() {
    let mut store = GuardedSessionStore::default();
    assert_eq!(
        store.store_record(&address('a', 1), &fresh_record()),
        Err(KeysError::SessionBelowFloor)
    );
    let refused = run_ready(
        store
            .as_libsignal()
            .store_session(address('a', 1).as_libsignal(), &SessionRecord::new_fresh()),
    )
    .expect("ready")
    .expect_err("refused");
    assert_eq!(map_protocol_error(&refused), KeysError::SessionBelowFloor);
    assert!(
        store
            .load_record(&address('a', 1))
            .expect("loads")
            .is_none()
    );
    assert!(!fresh_record().meets_floor());
}

#[test]
fn a_started_session_meets_the_floor_on_both_sides_and_its_record_is_stored() {
    let mut pair = pair();
    let first = first_message(&mut pair, b"hello bob");
    assert!(first.starts_session());
    let opened = decrypt::decrypt(&first, &mut pair.bob.stores()).expect("opens");
    assert_eq!(&**opened, b"hello bob");
    for side in [&pair.alice, &pair.bob] {
        let record = side
            .sessions
            .load_record(&side.remote)
            .expect("loads")
            .expect("a record");
        assert!(record.meets_floor());
        assert!(record.has_fresh_sender_chain(now()).expect("reads"));
        let mut copy = GuardedSessionStore::new();
        copy.store_record(&side.remote, &record).expect("stored");
        assert!(copy.load_record(&side.remote).expect("loads").is_some());
    }
    assert!(
        !pair.bob.pre_keys.holds(3).expect("answers"),
        "the one-time prekey is spent"
    );
}

#[test]
fn replies_and_replays_go_through_the_one_decrypt() {
    let mut pair = pair();
    let first = first_message(&mut pair, b"one");
    decrypt::decrypt(&first, &mut pair.bob.stores()).expect("opens");
    let reply = session_cipher::encrypt(b"two", &mut pair.bob.stores(), now()).expect("sealed");
    assert_eq!(reply.kind(), Some(CiphertextKind::Ratchet));
    let opened: Zeroizing<Vec<u8>> =
        decrypt::decrypt(&reply, &mut pair.alice.stores()).expect("opens");
    assert_eq!(&**opened, b"two");
    let replayed = SignalCiphertext::parse(CiphertextKind::Ratchet, reply.body()).expect("parses");
    assert_eq!(
        decrypt::decrypt(&replayed, &mut pair.alice.stores()).err(),
        Some(KeysError::DuplicateMessage)
    );
}

#[test]
fn a_bundle_of_an_unexpected_identity_starts_nothing() {
    let mut pair = pair();
    let mut rng = AbortingRng;
    let (stranger, _) = identity(&mut rng);
    pair.bundle.identity = stranger;
    let bundle = bundle::build(&pair.bundle).expect("bundle");
    let refused = session_cipher::start_from_bundle(&mut pair.alice.stores(), &bundle, now());
    assert!(refused.is_err());
    assert!(
        pair.alice
            .sessions
            .load_record(&pair.alice.remote)
            .expect("loads")
            .is_none()
    );
    assert!(session_cipher::encrypt(b"x", &mut pair.alice.stores(), now()).is_err());
}

#[test]
fn a_first_message_opens_with_the_checked_kyber_store_and_its_check_sees_the_base_key() {
    let mut pair = pair();
    let mut kyber = checked_kyber(&mut pair, true);
    let first = first_message(&mut pair, b"checked");
    let base_key = first.session_starting_base_key().expect("a first message");
    let opened =
        decrypt::decrypt_first_message(&first, &mut pair.bob.stores(), &mut kyber).expect("opens");
    assert_eq!(&**opened, b"checked");
    assert_eq!(kyber.check().handed, vec![base_key]);
}

#[test]
fn a_refusal_of_the_check_opens_nothing_and_stores_no_state() {
    let mut pair = pair();
    let mut kyber = checked_kyber(&mut pair, false);
    let first = first_message(&mut pair, b"refused");
    assert!(decrypt::decrypt_first_message(&first, &mut pair.bob.stores(), &mut kyber).is_err());
    assert_eq!(kyber.check_mut().handed.len(), 1);
    assert!(
        pair.bob
            .sessions
            .load_record(&pair.bob.remote)
            .expect("loads")
            .is_none()
    );
}

#[test]
fn a_one_time_prekey_is_held_until_libsignal_removes_it() {
    let (public, private) = generate_pair(&mut AbortingRng).expect("pair");
    let record = pre_key_record(7.into(), &public, &private).expect("record");
    let mut store = SessionPreKeys::default();
    assert!(!store.holds(7).expect("answers"));
    store.save(7.into(), &public, &private).expect("saved");
    assert!(store.holds(7).expect("answers"));
    assert!(!store.holds(8).expect("answers"));
    let held = store.record(7).expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());
    let inner = store.as_libsignal();
    let held = run_ready(inner.get_pre_key(7.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());
    run_ready(inner.remove_pre_key(7.into()))
        .expect("ready")
        .expect("removed");
    assert!(!store.holds(7).expect("answers"));
}

#[test]
fn a_signed_prekey_is_read_back_as_saved() {
    let (public, private) = generate_pair(&mut AbortingRng).expect("pair");
    let created = PrekeyTimestamp::from_epoch_millis(1);
    let record = signed_pre_key_record(5.into(), created, &public, &private, &[0; SIGNATURE_LEN])
        .expect("record");
    let mut store = SessionSignedPreKeys::default();
    assert!(
        run_ready(store.as_libsignal().get_signed_pre_key(5.into()))
            .expect("ready")
            .is_err()
    );
    store
        .save(5.into(), created, &public, &private, &[0; SIGNATURE_LEN])
        .expect("saved");
    let held = run_ready(store.as_libsignal().get_signed_pre_key(5.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());
    assert_eq!(held.id().expect("id"), 5.into());
}

#[test]
fn a_kyber_prekey_is_read_back_and_refuses_a_base_key_marked_twice() {
    let mut rng = AbortingRng;
    let (public, secret) = crate::kem::generate_pair(&mut rng).expect("pair");
    let created = PrekeyTimestamp::from_epoch_millis(1);
    let record = kyber_pre_key_record(9.into(), created, &public, &secret, &[0; SIGNATURE_LEN])
        .expect("record");
    let mut store = SessionKyberPreKeys::default();
    store
        .save(9.into(), created, &public, &secret, &[0; SIGNATURE_LEN])
        .expect("saved");
    let inner = store.as_libsignal();
    let held = run_ready(inner.get_kyber_pre_key(9.into()))
        .expect("ready")
        .expect("held");
    assert_eq!(held.serialize().ok(), record.serialize().ok());

    let (base_key, _) = generate_pair(&mut rng).expect("pair");
    let base_key = base_key.to_libsignal_key().expect("key");
    let mut mark = || run_ready(inner.mark_kyber_pre_key_used(9.into(), 5.into(), &base_key));
    assert!(mark().expect("ready").is_ok(), "first use");
    assert!(mark().expect("ready").is_err(), "a base key used twice");
}
