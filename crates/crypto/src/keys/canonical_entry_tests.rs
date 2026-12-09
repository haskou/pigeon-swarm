// SPDX-License-Identifier: AGPL-3.0-only
//! Every entry of the adapter that hands out a key from a session record reads
//! it through the canonical parser (ADR 0001 section 2.9): a 34-byte key (a
//! trailing byte libsignal tolerates), a wrong type byte and an alias with bit
//! 255 set never come out as a key.
//!
//! Each record is built from one `current_session` field and written back by
//! libsignal, so the record is in canonical encoding and only the key inside
//! it is not. Field numbers: libsignal `storage.proto` at the pinned revision.

use libsignal_protocol::SessionRecord;

use super::session_record::{NonCanonicalRecord, SignalSessionRecord};
use super::test_support::real_curve_public_bytes;
use crate::error::IdentityKeyError;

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
        Self {
            local: real_curve_public_bytes(),
            remote: real_curve_public_bytes(),
            alice_base: real_curve_public_bytes(),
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
        ("trailing byte", bad.trailing, IdentityKeyError::BadLength),
        ("wrong type byte", bad.wrong_type, IdentityKeyError::BadType),
        ("bit 255 set", bad.alias, IdentityKeyError::NotCanonical),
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
        Err(IdentityKeyError::NotCanonical),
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
        Err(IdentityKeyError::NotCanonical),
        "bit 255 set"
    );
}
