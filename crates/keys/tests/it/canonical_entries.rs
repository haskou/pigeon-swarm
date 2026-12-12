// SPDX-License-Identifier: AGPL-3.0-only
//! Every public entry of the adapter that hands out a key from a session record
//! or from a received first message reads it through the canonical parser (ADR
//! 0001 section 2.9): a 34-byte key (a trailing byte libsignal tolerates), a
//! wrong type byte and an alias with bit 255 set never come out as a key. It
//! drives the public API only, as `pigeon-crypto` does.
//!
//! Each record is built from one `current_session` field and written back by
//! libsignal, so the record is in canonical encoding and only the key inside
//! it is not. Field numbers: libsignal `storage.proto` at the pinned revision.
//!
//! Each first message is a real one, sealed by a real session, with one key
//! field rewritten in the message bytes: the base key and the identity key are
//! top-level fields of the message, outside its MAC, so the bytes still parse.
//! Field numbers: libsignal `wire.proto` at the pinned revision.

use libsignal_protocol::SessionRecord;
use pigeon_keys::bundle::{self, BundleParts, SignalPreKeyBundle};
use pigeon_keys::curve::{CurvePrivateKey, CurvePublicKey, SIGNATURE_LEN};
use pigeon_keys::error::{KeysError, PublicKeyError};
use pigeon_keys::ids::{KyberPrekeyId, OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId};
use pigeon_keys::kem::{KemPublicKey, KemSecretKey};
use pigeon_keys::kyber_store::HeldKyberPreKeys;
use pigeon_keys::message::{CiphertextKind, SignalCiphertext, SignalPreKeyMessage};
use pigeon_keys::session_record::{NonCanonicalRecord, SignalSessionRecord};
use pigeon_keys::session_store::{SessionPreKeys, SessionSignedPreKeys};
use rand09::CryptoRng;

use crate::session_parts;
use pigeon_crypto_primitives::random::AbortingRng;

/// The serialized public key of a fresh Curve25519 pair.
fn real_curve_public_bytes(rng: &mut impl CryptoRng) -> Vec<u8> {
    session_parts::identity(rng).0.serialize().to_vec()
}

/// `RecordStructure.current_session`.
const CURRENT_SESSION_FIELD: u8 = 1;
/// `SessionStructure.local_identity_public`.
const LOCAL_IDENTITY_FIELD: u8 = 2;
/// `SessionStructure.remote_identity_public`.
const REMOTE_IDENTITY_FIELD: u8 = 3;
/// `SessionStructure.alice_base_key`.
const ALICE_BASE_KEY_FIELD: u8 = 13;
/// Protobuf wire type of a bytes or message field.
const LENGTH_DELIMITED: u8 = 2;

/// One length-delimited protobuf field with a one-byte length.
fn field(number: u8, value: &[u8]) -> Vec<u8> {
    let length = u8::try_from(value.len()).expect("a short field");
    assert!(length < 0x80, "a one-byte varint length");
    let mut out = vec![(number << 3) | LENGTH_DELIMITED, length];
    out.extend_from_slice(value);
    out
}

/// The three keys of one current state.
struct StateKeys {
    local: Vec<u8>,
    remote: Vec<u8>,
    alice_base: Vec<u8>,
}

impl StateKeys {
    fn valid() -> Self {
        let mut rng = AbortingRng;
        Self {
            local: real_curve_public_bytes(&mut rng),
            remote: real_curve_public_bytes(&mut rng),
            alice_base: real_curve_public_bytes(&mut rng),
        }
    }

    /// The record field of this state, before libsignal writes it back.
    fn current_session_field(&self) -> Vec<u8> {
        let mut state = field(LOCAL_IDENTITY_FIELD, &self.local);
        state.extend(field(REMOTE_IDENTITY_FIELD, &self.remote));
        state.extend(field(ALICE_BASE_KEY_FIELD, &self.alice_base));
        field(CURRENT_SESSION_FIELD, &state)
    }

    /// The record of this state as libsignal writes it.
    fn record_bytes(&self) -> Vec<u8> {
        SessionRecord::deserialize(&self.current_session_field())
            .expect("libsignal reads the record")
            .serialize()
            .expect("libsignal writes the record")
    }

    fn record(&self) -> SignalSessionRecord {
        SignalSessionRecord::from_serialized(&self.record_bytes()).expect("a canonical record")
    }
}

/// The three bad encodings of the canonical key `key`.
struct BadEncodings {
    trailing: Vec<u8>,
    wrong_type: Vec<u8>,
    alias: Vec<u8>,
}

fn bad_encodings_of(key: &[u8]) -> BadEncodings {
    assert_eq!(key.len(), 33, "a canonical key");
    let mut trailing = key.to_vec();
    trailing.push(0);
    let mut wrong_type = key.to_vec();
    wrong_type[0] = 0x06;
    let mut alias = key.to_vec();
    alias[32] |= 0x80;
    BadEncodings {
        trailing,
        wrong_type,
        alias,
    }
}

fn empty_record() -> SignalSessionRecord {
    let bytes = SessionRecord::new_fresh()
        .serialize()
        .expect("libsignal writes an empty record");
    SignalSessionRecord::from_serialized(&bytes).expect("an empty record is canonical")
}

#[test]
fn a_record_is_read_only_in_its_canonical_encoding() {
    let keys = StateKeys::valid();
    assert!(SignalSessionRecord::from_serialized(&keys.record_bytes()).is_ok());

    let mut twice = keys.current_session_field();
    twice.extend(StateKeys::valid().current_session_field());
    assert!(
        SessionRecord::deserialize(&twice).is_ok(),
        "libsignal alone reads a repeated current state"
    );
    assert_eq!(
        SignalSessionRecord::from_serialized(&twice).err(),
        Some(NonCanonicalRecord),
        "a second encoding of one record is refused"
    );
    assert_eq!(
        SignalSessionRecord::from_serialized(&[0xff; 7]).err(),
        Some(NonCanonicalRecord),
        "bytes libsignal cannot read are refused"
    );
}

#[test]
fn the_base_key_of_a_record_comes_only_through_the_canonical_parser() {
    let keys = StateKeys::valid();
    assert_eq!(
        keys.record()
            .alice_base_key()
            .map(|key| key.map(|key| key.serialize().to_vec())),
        Ok(Some(keys.alice_base.clone())),
        "canonical key"
    );
    assert_eq!(
        empty_record().alice_base_key(),
        Ok(None),
        "no current state"
    );

    let bad = bad_encodings_of(&keys.alice_base);
    for (name, encoding, error) in [
        ("trailing byte", bad.trailing, PublicKeyError::BadLength),
        ("wrong type byte", bad.wrong_type, PublicKeyError::BadType),
        ("bit 255 set", bad.alias, PublicKeyError::NotCanonical),
    ] {
        let record = StateKeys {
            alice_base: encoding,
            ..StateKeys::valid()
        }
        .record();
        assert_eq!(record.alice_base_key(), Err(error), "{name}");
    }
}

#[test]
fn the_local_identity_key_of_a_record_comes_only_through_the_canonical_parser() {
    let keys = StateKeys::valid();
    assert_eq!(
        keys.record()
            .local_identity_key()
            .map(|key| key.map(|key| key.serialize().to_vec())),
        Ok(Some(keys.local.clone())),
        "canonical key"
    );
    assert_eq!(
        empty_record().local_identity_key(),
        Ok(None),
        "no current state"
    );

    let bad = bad_encodings_of(&keys.local);
    let with_local = |local: Vec<u8>| {
        StateKeys {
            local,
            ..StateKeys::valid()
        }
        .record()
    };
    // libsignal drops the trailing byte before the adapter sees the key: the
    // one value that comes out is the 33-byte encoding.
    assert_eq!(
        with_local(bad.trailing)
            .local_identity_key()
            .map(|key| key.map(|key| key.serialize().to_vec())),
        Ok(Some(keys.local.clone())),
        "trailing byte"
    );
    assert!(
        with_local(bad.wrong_type).local_identity_key().is_err(),
        "wrong type byte"
    );
    assert_eq!(
        with_local(bad.alias).local_identity_key(),
        Err(PublicKeyError::NotCanonical),
        "bit 255 set"
    );
}

#[test]
fn the_remote_identity_key_of_a_record_comes_only_through_the_canonical_parser() {
    let keys = StateKeys::valid();
    assert_eq!(
        keys.record()
            .remote_identity_key()
            .map(|key| key.map(|key| key.serialize().to_vec())),
        Ok(Some(keys.remote.clone())),
        "canonical key"
    );
    assert_eq!(
        empty_record().remote_identity_key(),
        Ok(None),
        "no current state"
    );

    let bad = bad_encodings_of(&keys.remote);
    let with_remote = |remote: Vec<u8>| {
        StateKeys {
            remote,
            ..StateKeys::valid()
        }
        .record()
    };
    assert_eq!(
        with_remote(Vec::new()).remote_identity_key(),
        Ok(None),
        "no peer key"
    );
    // libsignal drops the trailing byte before the adapter sees the key: the
    // one value that comes out is the 33-byte encoding.
    assert_eq!(
        with_remote(bad.trailing)
            .remote_identity_key()
            .map(|key| key.map(|key| key.serialize().to_vec())),
        Ok(Some(keys.remote.clone())),
        "trailing byte"
    );
    assert!(
        with_remote(bad.wrong_type).remote_identity_key().is_err(),
        "wrong type byte"
    );
    assert_eq!(
        with_remote(bad.alias).remote_identity_key(),
        Err(PublicKeyError::NotCanonical),
        "bit 255 set"
    );
}

// ------------------------------------------------------ received first message

/// `PreKeySignalMessage.base_key`.
const MESSAGE_BASE_KEY_FIELD: u8 = 2;
/// `PreKeySignalMessage.identity_key`.
const MESSAGE_IDENTITY_KEY_FIELD: u8 = 3;

/// The body of a first message of a real session, as the receiver gets it:
/// Alice starts from Bob's bundle and seals one message.
fn first_message() -> Vec<u8> {
    let mut rng = AbortingRng;
    let bob = session_parts::bob_keys(&mut rng);
    let (_, alice_private) = session_parts::identity(&mut rng);
    let mut alice = session_parts::Side::new(
        session_parts::address('a', 1),
        session_parts::address('b', 2),
        alice_private,
        11,
        bob.bundle.identity,
    );
    session_parts::first_message(&mut alice, &bob.bundle, b"first")
        .body()
        .to_vec()
}

/// `framed` with the value `old` of the top-level field `number` replaced by
/// `new`. The field must occur exactly once.
fn with_field_value(framed: &[u8], number: u8, old: &[u8], new: &[u8]) -> Vec<u8> {
    let needle = field(number, old);
    let starts: Vec<usize> = framed
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle.as_slice())
        .map(|(start, _)| start)
        .collect();
    assert_eq!(starts.len(), 1, "the field occurs once in the message");
    let start = starts[0];
    let mut out = framed[..start].to_vec();
    out.extend(field(number, new));
    out.extend_from_slice(&framed[start + needle.len()..]);
    out
}

/// The base key and the identity key a first message hands out, each as its
/// 33 bytes.
type MessageKeys = (
    Result<Vec<u8>, PublicKeyError>,
    Result<Vec<u8>, PublicKeyError>,
);

/// The keys the received bytes `framed` hand out, through the same parse and
/// accessors as the receive path; `None` when the bytes are refused as a first
/// message.
fn keys_of(framed: &[u8]) -> Option<MessageKeys> {
    let message = SignalPreKeyMessage::of(
        SignalCiphertext::parse(CiphertextKind::SessionStart, framed).ok()?,
    )?;
    Some((
        message.base_key().map(|key| key.serialize().to_vec()),
        message.identity_key().map(|key| key.serialize().to_vec()),
    ))
}

/// The canonical base key and identity key of `framed`.
fn canonical_keys_of(framed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (base, identity) = keys_of(framed).expect("a real first message is read");
    (
        base.expect("a canonical base key"),
        identity.expect("a canonical identity key"),
    )
}

/// The rule for each bad encoding of the key `canonical` in field `number` of
/// `framed`: no second value of the key and no key that is not canonical comes
/// out. A refusal of the whole message is also safe. `pick` chooses the key.
fn assert_no_second_encoding(
    framed: &[u8],
    number: u8,
    canonical: &[u8],
    pick: fn(MessageKeys) -> Result<Vec<u8>, PublicKeyError>,
) {
    let unchanged = with_field_value(framed, number, canonical, canonical);
    assert_eq!(
        unchanged, framed,
        "rewriting the same value changes nothing"
    );
    let bad = bad_encodings_of(canonical);
    let read =
        |encoding: &[u8]| keys_of(&with_field_value(framed, number, canonical, encoding)).map(pick);
    // libsignal drops a trailing byte before the adapter sees the key: the
    // only value that may come out is the 33-byte encoding.
    if let Some(found) = read(&bad.trailing) {
        assert!(
            found.is_err() || found == Ok(canonical.to_vec()),
            "trailing byte: {found:?}"
        );
    }
    if let Some(found) = read(&bad.wrong_type) {
        assert!(found.is_err(), "wrong type byte: {found:?}");
    }
    if let Some(found) = read(&bad.alias) {
        assert_eq!(found, Err(PublicKeyError::NotCanonical), "bit 255 set");
    }
}

#[test]
fn the_base_key_of_a_first_message_comes_only_through_the_canonical_parser() {
    let framed = first_message();
    let (base, _) = canonical_keys_of(&framed);
    assert_no_second_encoding(&framed, MESSAGE_BASE_KEY_FIELD, &base, |(base, _)| base);
}

#[test]
fn the_identity_key_of_a_first_message_comes_only_through_the_canonical_parser() {
    let framed = first_message();
    let (_, identity) = canonical_keys_of(&framed);
    assert_no_second_encoding(
        &framed,
        MESSAGE_IDENTITY_KEY_FIELD,
        &identity,
        |(_, identity)| identity,
    );
}

// ------------------------------------------------------ typed entries

/// The other entries that take key material take the key newtypes, each of
/// which exists only after its canonical parser: no byte slice reaches a
/// prekey record or a bundle. A change to a byte parameter does not compile.
type SaveOneTime =
    fn(&mut SessionPreKeys, OneTimePrekeyId, &CurvePublicKey, &CurvePrivateKey) -> Saved;
/// The signed prekey entry: newtype halves and a fixed-length signature.
type SaveSigned = fn(
    &mut SessionSignedPreKeys,
    SignedPrekeyId,
    PrekeyTimestamp,
    &CurvePublicKey,
    &CurvePrivateKey,
    &Signature,
) -> Saved;
/// The Kyber prekey entry: newtype halves and a fixed-length signature.
type HoldKyber = fn(
    &mut HeldKyberPreKeys<()>,
    KyberPrekeyId,
    PrekeyTimestamp,
    &KemPublicKey,
    &KemSecretKey,
    &Signature,
) -> Saved;
/// The result of every typed entry.
type Saved = Result<(), KeysError>;
/// The signature every prekey entry takes.
type Signature = [u8; SIGNATURE_LEN];

const _: SaveOneTime = SessionPreKeys::save;
const _: SaveSigned = SessionSignedPreKeys::save;
const _: HoldKyber = HeldKyberPreKeys::<()>::hold;
const _: fn(&BundleParts) -> Result<SignalPreKeyBundle, KeysError> = bundle::build;
