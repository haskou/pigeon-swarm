// SPDX-License-Identifier: AGPL-3.0-only
//! The test helpers of `test_support`, each against real libsignal keys,
//! records and sessions: the tests of `pigeon-crypto` lean on them, so each
//! one is held here to what its documentation says.

use libsignal_protocol::SessionRecord;
use pigeon_crypto_base::secret::Secret;

use crate::aead::ObjectKey;
use crate::curve::{CurvePrivateKey, CurvePublicKey};
use crate::decrypt;
use crate::error::{KeysError, PublicKeyError};
use crate::ids::PrekeyTimestamp;
use crate::kem::KemPublicKey;
use crate::kyber_store::{HeldKyberPreKeys, MarkCheck};
use crate::session_cipher;
use crate::session_pair::{first_message, now, pair};
use crate::test_support::{
    RecordView, chosen_object_key, clamped_scalar, decrypt_without_the_floor, kyber_record,
    libsignal_accepts, libsignal_public_key_of, libsignal_reads_and_verifies, libsignal_reads_pool,
    object_key_bytes, one_time_record, real_curve_private_bytes, real_curve_public_bytes,
    real_curve_public_key, real_kem_pair_bytes, real_kem_public_key_bytes,
    real_kyber1024_pair_bytes, session_flags, signed_record, start_over, with_group_order_added,
};
use crate::{bundle, session_record::SignalSessionRecord};
use pigeon_crypto_primitives::random::AbortingRng;

/// A check that accepts every first message.
struct AcceptAll;

impl MarkCheck for AcceptAll {
    fn accept(&mut self, _: u32, _: u32, _: Result<CurvePublicKey, PublicKeyError>) -> bool {
        true
    }
}

fn scalar(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

/// A locked block filled in place with `bytes`.
fn secret(bytes: &[u8]) -> Secret<[u8; 32]> {
    let mut block = Secret::zeroed();
    block.fill_in_place().copy_from_slice(bytes);
    block
}

#[test]
fn a_signature_with_the_group_order_added_is_a_second_encoding_only_libsignal_accepts() {
    let mut rng = AbortingRng;
    let private = CurvePrivateKey::new(secret(&real_curve_private_bytes(&mut rng)));
    let public = private.public_key().expect("derived");
    let signature = private.sign(b"message", &mut rng).expect("signed");
    let second = with_group_order_added(&signature).expect("s is below the group order");
    assert_ne!(second, signature);
    assert_eq!(second[..32], signature[..32]);
    assert_eq!(second[63] & 0x80, signature[63] & 0x80);
    assert!(libsignal_accepts(public.as_bytes(), b"message", &second));
    assert!(!public.verify_xeddsa(b"message", &second));
    let mut high = signature;
    high[32..].fill(0xff);
    assert_eq!(with_group_order_added(&high), None);
}

#[test]
fn the_group_order_is_added_to_the_scalar_alone_and_each_sign_bit_is_kept() {
    let mut expected = crate::curve::GROUP_ORDER_LE;
    expected[0] += 1;
    for sign_bit in [0x00, 0x80] {
        let mut signature = [0x5a; 64];
        signature[32..].fill(0);
        signature[32] = 1;
        signature[63] = sign_bit;
        let second = with_group_order_added(&signature).expect("s = 1 is below the group order");
        assert_eq!(second[..32], signature[..32]);
        assert_eq!(second[32..63], expected[..31]);
        assert_eq!(second[63], expected[31] | sign_bit);
    }
}

#[test]
fn libsignal_alone_verifies_only_the_signed_message_under_a_key_it_reads() {
    let mut rng = AbortingRng;
    let private = CurvePrivateKey::new(secret(&real_curve_private_bytes(&mut rng)));
    let public = private.public_key().expect("derived");
    let signature = private.sign(b"message", &mut rng).expect("signed");
    assert!(libsignal_accepts(public.as_bytes(), b"message", &signature));
    assert!(!libsignal_accepts(public.as_bytes(), b"other", &signature));
    assert!(!libsignal_accepts(
        &public.as_bytes()[..32],
        b"message",
        &signature
    ));
    assert!(libsignal_reads_and_verifies(
        public.as_bytes(),
        b"message",
        &signature
    ));
    assert!(!libsignal_reads_and_verifies(
        public.as_bytes(),
        b"other",
        &signature
    ));
    assert!(!libsignal_reads_and_verifies(
        &[0_u8; 33],
        b"message",
        &signature
    ));
}

#[test]
fn the_fresh_key_helpers_return_real_canonical_keys_of_their_kind() {
    let mut rng = AbortingRng;
    let first = real_curve_public_key(&mut rng).expect("canonical");
    assert_ne!(real_curve_public_key(&mut rng).expect("canonical"), first);
    let public = real_curve_public_bytes(&mut rng);
    assert!(CurvePublicKey::from_serialized(&public).is_ok());
    let private = scalar(&real_curve_private_bytes(&mut rng));
    let derived = CurvePrivateKey::new(secret(&private))
        .public_key()
        .expect("derived");
    assert_eq!(libsignal_public_key_of(&private), Ok(*derived.as_bytes()));
    assert!(KemPublicKey::from_serialized(&real_kem_public_key_bytes(&mut rng)).is_ok());
    let (kem_public, kem_secret) = real_kem_pair_bytes(&mut rng);
    assert!(KemPublicKey::from_serialized(&kem_public).is_ok());
    assert_eq!((kem_public.len(), kem_secret.len()), (1569, 3169));
    let (kyber_public, kyber_secret) = real_kyber1024_pair_bytes(&mut rng);
    assert_eq!((kyber_public[0], kyber_secret[0]), (0x08, 0x08));
    assert!(KemPublicKey::from_serialized(&kyber_public).is_err());
}

#[test]
fn a_scalar_reads_back_clamped_and_only_at_thirty_two_bytes() {
    let clamped = clamped_scalar(&[0xff; 32]).expect("32 bytes");
    assert_eq!(clamped[0] & 0b111, 0);
    assert_eq!(clamped[31] & 0b1100_0000, 0b0100_0000);
    assert_eq!(clamped[1..31], [0xff; 30]);
    assert_eq!(clamped_scalar(&clamped), Ok(clamped));
    assert_eq!(clamped_scalar(&[0xff; 31]), Err(KeysError::Internal));
}

#[test]
fn the_pool_reference_reads_a_pool_and_nothing_else() {
    let pool: String = std::iter::repeat_n('a', 64).collect();
    assert!(libsignal_reads_pool(&pool));
    assert!(!libsignal_reads_pool(&pool[..63]));
    assert!(!libsignal_reads_pool(&pool.to_uppercase()));
}

#[test]
fn an_object_key_shows_the_bytes_it_was_built_from() {
    let key = ObjectKey::new(secret(&[7; 32]));
    assert_eq!(object_key_bytes(&key), &[7; 32]);
}

#[test]
fn a_chosen_object_key_holds_the_bytes_it_was_given_and_no_other() {
    let key = chosen_object_key(secret(&[9; 32]));
    assert_eq!(object_key_bytes(&key), &[9; 32]);
    assert_ne!(object_key_bytes(&key), &[7; 32]);
}

#[test]
fn each_prekey_record_reads_back_what_was_saved_and_nothing_under_another_id() {
    let pair = pair();
    let parts = &pair.bundle;
    let one_time = one_time_record(&pair.bob.pre_keys, 3)
        .expect("reads")
        .expect("held");
    let expected = parts.one_time.expect("a one-time prekey").key;
    assert_eq!((one_time.id, one_time.created_millis), (3, 0));
    assert_eq!(one_time.signature, Vec::<u8>::new());
    assert_eq!(one_time.public, expected.as_bytes().to_vec());
    assert_eq!(one_time.private.len(), 32);
    assert_eq!(one_time_record(&pair.bob.pre_keys, 9), Ok(None));
    let signed = signed_record(&pair.bob.signed_pre_keys, 4)
        .expect("reads")
        .expect("held");
    assert_eq!(
        signed,
        RecordView {
            id: 4,
            created_millis: 1_700_000_000_000,
            signature: parts.signed.signature.to_vec(),
            public: parts.signed.key.as_bytes().to_vec(),
            private: signed.private.clone(),
        }
    );
    assert_eq!(signed.private.len(), 32);
    assert_eq!(signed_record(&pair.bob.signed_pre_keys, 9), Ok(None));
    let mut rng = AbortingRng;
    let (public, secret) = crate::kem::generate_pair(&mut rng).expect("kem pair");
    let signature = pair
        .bob_identity
        .sign(public.as_bytes(), &mut rng)
        .expect("signed");
    let mut held = HeldKyberPreKeys::new(AcceptAll);
    let created = PrekeyTimestamp::from_epoch_millis(5);
    held.hold(6.into(), created, &public, &secret, &signature)
        .expect("held");
    let kyber = kyber_record(&held, 6).expect("reads").expect("held");
    assert_eq!((kyber.id, kyber.created_millis), (6, 5));
    assert_eq!(kyber.signature, signature.to_vec());
    assert_eq!(kyber.public, public.as_bytes().to_vec());
    assert_eq!(kyber.private.len(), 3169);
    assert_eq!(kyber_record(&held, 7), Ok(None));
}

#[test]
fn a_started_session_reads_as_a_pqxdh_state_with_a_sender_chain_and_spqr() {
    let mut pair = pair();
    first_message(&mut pair, b"hello");
    let record = pair
        .alice
        .sessions
        .load_record(&pair.alice.remote)
        .expect("loads")
        .expect("a record");
    let flags = session_flags(&record).expect("reads");
    assert_eq!(flags.version, 4);
    assert!(flags.sender_chain && flags.pqxdh && flags.spqr);
    assert_eq!(record.has_pending_kyber_ciphertext(), Ok(true));
    assert_eq!(record.has_fresh_sender_chain(now()), Ok(true));
    let bytes = record.serialize().expect("serializes");
    let back = SignalSessionRecord::from_serialized(&bytes).expect("canonical");
    assert!(back.meets_floor());
    assert_eq!(*back.serialize().expect("serializes"), *bytes);
    let mut archived = record;
    archived.archive_current_state().expect("archived");
    assert!(session_flags(&archived).is_err());
    assert!(archived.has_pending_kyber_ciphertext().is_err());
    assert_eq!(archived.has_fresh_sender_chain(now()), Ok(false));
    assert!(!archived.meets_floor());
}

#[test]
fn starting_over_keeps_the_old_state_archived_under_a_new_current_one() {
    let mut pair = pair();
    first_message(&mut pair, b"hello");
    let old = pair
        .alice
        .sessions
        .load_record(&pair.alice.remote)
        .expect("loads")
        .expect("a record");
    let old_base = old.alice_base_key().expect("canonical");
    pair.bundle.one_time = None;
    let fresh = bundle::build(&pair.bundle).expect("bundle");
    let new = start_over(&old, &mut pair.alice.stores(), &fresh, now()).expect("started");
    let new_base = new.alice_base_key().expect("canonical");
    assert!(new_base.is_some());
    assert_ne!(new_base, old_base);
    let mut previous: SignalSessionRecord = new;
    previous.archive_current_state().expect("archived");
    assert_eq!(previous.alice_base_key(), Ok(None));
}

#[test]
fn a_first_message_opens_on_the_plain_store_and_a_ratchet_message_needs_its_session() {
    let fresh = SessionRecord::new_fresh().serialize().expect("serializes");
    let empty = SignalSessionRecord::from_serialized(&fresh).expect("canonical");
    let mut pair = pair();
    let first = first_message(&mut pair, b"hello");
    let opened = decrypt_without_the_floor(&first, &empty, &mut pair.bob.stores()).expect("opens");
    assert_eq!(&**opened, b"hello");
    let mut other = pair_of_sessions();
    let reply = session_cipher::encrypt(b"two", &mut other.bob.stores(), now()).expect("sealed");
    assert!(decrypt_without_the_floor(&reply, &empty, &mut other.alice.stores()).is_err());
    let record = other
        .alice
        .sessions
        .load_record(&other.alice.remote)
        .expect("loads")
        .expect("a record");
    let opened =
        decrypt_without_the_floor(&reply, &record, &mut other.alice.stores()).expect("opens");
    assert_eq!(&**opened, b"two");
}

/// A pair whose session Bob has accepted.
fn pair_of_sessions() -> crate::session_pair::Pair {
    let mut pair = pair();
    let first = first_message(&mut pair, b"one");
    decrypt::decrypt(&first, &mut pair.bob.stores()).expect("opens");
    pair
}
