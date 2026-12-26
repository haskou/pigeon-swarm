// SPDX-License-Identifier: AGPL-3.0-only
//! The dual-signed identity records through the public API, with real `XEdDSA` (libsignal) and
//! ML-DSA-87 (`ml-dsa`) keys derived from seeds; no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_pq::PQ_SIGNATURE_LEN;
use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::identity_records::profile::{
    ProfileContent, VerifiedProfile, image_reference, original_matches,
};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner, check_newer};
use pigeon_crypto::mothers::{self, Account, SignatureHalf, flipped_signature};
use pigeon_proto::identity_records as wire_records;
use pigeon_proto::identity_records::{
    Extension, IdentityRecordFields, ImageFormat, NetworkId, RECORD_FORMAT, RecordEncodingError,
    RecordExtras, RecordField, RecordSignature, Signed,
};
use support::{SEED_V1, SEED_V2, SEED_V3, from_hex, hex};

/// A fourth test seed whose identity public key serves as a device key.
const SEED_D4: &[u8; 64] = b"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

/// Spec section 3.13.7 vector 1: the `AccountId` of `SEED_V1` (row
/// `vector1.account_id` of the Python oracle, `tests/vectors/account_id_v2.txt`).
const ACCOUNT_ID_VECTOR_1: &str =
    "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef";

fn networks() -> Vec<NetworkId> {
    vec![
        NetworkId::new(b"public".to_vec()).expect("valid"),
        NetworkId::new(b"family".to_vec()).expect("valid"),
    ]
}

/// A canonical public key that is not any account's device key: the
/// identity public key of another test seed.
fn device_key(seed: &[u8; 64]) -> DeviceAuthPublicKey {
    let public = *Account::of(seed).identity_public_key();
    DeviceAuthPublicKey::from_serialized(&public.serialize()).expect("canonical")
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid id")
}

/// Device 1, and device 2 whose first key was revoked and whose id was given
/// to a new key (decision Q3: ids are reused, keys never).
fn devices() -> DeviceSet {
    let mut set = DeviceSet::new();
    set.add(device(1), device_key(SEED_V2)).expect("free id");
    set.add(device(2), device_key(SEED_V3)).expect("free id");
    set.revoke(&device_key(SEED_V3)).expect("listed");
    set.add(device(2), device_key(SEED_D4))
        .expect("id free again");
    set
}

fn named(display_name: &str) -> ProfileContent {
    ProfileContent {
        display_name: display_name.to_owned(),
        ..ProfileContent::default()
    }
}

/// The start of a WebP file, standing in for a thumbnail (the codec checks
/// declared fields only; decoding is the client's).
const WEBP_BYTES: &[u8] = b"RIFF\x0e\x00\x00\x00WEBPVP8 ";

fn avatar_thumbnail() -> wire_records::Thumbnail {
    wire_records::Thumbnail {
        format: ImageFormat::Webp,
        width: 192,
        height: 192,
        image: WEBP_BYTES.to_vec(),
    }
}

/// A list this verifier already holds, at `version` (the account's `devices()`).
fn known_device_list(signer: &RecordSigner<'_>, version: u64) -> VerifiedDeviceList {
    let bytes = signer
        .device_list_for_tests(version, &devices())
        .expect("signed");
    VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
}

fn account_id(account: &Account) -> AccountId {
    *account.signer().keys().account_id()
}

/// Decodes, changes and re-encodes a record without re-signing it.
fn tampered<F>(bytes: &[u8], change: impl FnOnce(&mut Signed<F>)) -> Vec<u8>
where
    Signed<F>: Codec,
{
    let mut signed = <Signed<F> as Codec>::decode(bytes);
    change(&mut signed);
    signed.encode_record()
}

trait Codec: Sized {
    fn decode(bytes: &[u8]) -> Self;
    fn encode_record(&self) -> Vec<u8>;
}

macro_rules! codec {
    ($record:ty) => {
        impl Codec for Signed<$record> {
            fn decode(bytes: &[u8]) -> Self {
                Signed::<$record>::decode(bytes).expect("decodes")
            }
            fn encode_record(&self) -> Vec<u8> {
                self.encode().expect("encodes")
            }
        }
    };
}
codec!(wire_records::IdentityDoc);
codec!(wire_records::DeviceList);
codec!(wire_records::Profile);

// ------------------------------------------------- AccountId

#[test]
fn a_verified_identity_doc_names_the_adr_0001_account_id_of_its_seed() {
    let alice = Account::of(SEED_V1);
    let bytes = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    let expected = *alice.signer().keys().account_id();
    assert_eq!(hex(expected.as_bytes()), ACCOUNT_ID_VECTOR_1);
    let doc = VerifiedIdentityDoc::verify(&bytes, &expected, None, None).expect("verifies");
    assert_eq!(hex(doc.keys().account_id().as_bytes()), ACCOUNT_ID_VECTOR_1);
    let signed = Signed::<wire_records::IdentityDoc>::decode(&bytes).expect("decodes");
    assert_eq!(hex(&signed.fields.account_id), ACCOUNT_ID_VECTOR_1);
}

#[test]
fn an_identity_doc_checked_for_another_account_is_refused() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let bytes = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    assert_eq!(
        VerifiedIdentityDoc::verify(&bytes, &account_id(&bob), None, None),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn an_account_id_that_is_not_the_hash_of_the_identity_key_is_refused() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let bytes = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    let claimed = tampered::<wire_records::IdentityDoc>(&bytes, |signed| {
        signed.fields.account_id = *account_id(&bob).as_bytes();
    });
    // Checked for Bob: the key hashes to Alice. Checked for Alice: the field says Bob.
    assert_eq!(
        VerifiedIdentityDoc::verify(&claimed, &account_id(&bob), None, None),
        Err(RecordError::WrongAccount)
    );
    assert_eq!(
        VerifiedIdentityDoc::verify(&claimed, &account_id(&alice), None, None),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn a_non_canonical_identity_key_is_refused_before_it_is_hashed() {
    let alice = Account::of(SEED_V1);
    let bytes = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    let aliased = tampered::<wire_records::IdentityDoc>(&bytes, |signed| {
        signed.fields.identity_public_key[32] |= 0x80; // bit 255 set: a second encoding
    });
    assert_eq!(
        VerifiedIdentityDoc::verify(&aliased, &account_id(&alice), None, None),
        Err(RecordError::InvalidKey)
    );
}

// ------------------------------------------------- versions

#[test]
fn every_record_with_an_equal_or_lower_version_is_refused() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let doc = signer.identity_doc(5, networks(), None).expect("signed");
    let list = signer.device_list_for_tests(5, &devices()).expect("signed");
    let profile = signer.profile(5, named("Alice"), None).expect("signed");
    let keys = signer.keys();
    for known in [5, 6, u64::MAX] {
        let refused = Err(RecordError::NotNewer { received: 5, known });
        assert_eq!(
            VerifiedIdentityDoc::verify(&doc, keys.account_id(), None, Some(known)).map(|_| ()),
            refused
        );
        let known_list = known_device_list(&signer, known);
        assert_eq!(
            VerifiedDeviceList::verify(&list, keys, Some(&known_list)).map(|_| ()),
            refused
        );
        assert_eq!(
            VerifiedProfile::verify(&profile, keys, Some(known)).map(|_| ()),
            refused
        );
    }
    // The lowest version a list with an entry can carry is 1: an entry's
    // `added_at` is at least 1 and at most the version (spec §3.10.4 point 7.1).
    for known in [None, Some(1), Some(4)] {
        assert_eq!(
            VerifiedIdentityDoc::verify(&doc, keys.account_id(), None, known)
                .expect("newer")
                .version(),
            5
        );
        let known_list = known.map(|version| known_device_list(&signer, version));
        assert_eq!(
            VerifiedDeviceList::verify(&list, keys, known_list.as_ref())
                .expect("newer")
                .version(),
            5
        );
        assert_eq!(
            VerifiedProfile::verify(&profile, keys, known)
                .expect("newer")
                .version(),
            5
        );
    }
}

#[test]
fn a_replayed_lower_version_cannot_be_relabelled_as_a_higher_one() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let old = signer.device_list_for_tests(3, &devices()).expect("signed");
    let relabelled = tampered::<wire_records::DeviceList>(&old, |signed| {
        signed.fields.version = 9;
    });
    assert_eq!(
        VerifiedDeviceList::verify(
            &relabelled,
            signer.keys(),
            Some(&known_device_list(&signer, 8))
        ),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn the_version_rule_is_strictly_greater() {
    assert_eq!(check_newer(2, Some(1)), Ok(()));
    assert!(check_newer(1, Some(1)).is_err());
}

// ------------------------------------------- criteria 1 and 6: signatures

#[test]
fn a_changed_signature_of_either_kind_is_refused_on_every_record() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let keys = signer.keys();
    let doc = signer.identity_doc(1, networks(), None).expect("signed");
    let list = signer.device_list_for_tests(1, &devices()).expect("signed");
    let profile = signer.profile(1, named("Alice"), None).expect("signed");
    for half in [SignatureHalf::Classical, SignatureHalf::PostQuantum] {
        let bad_doc = tampered::<wire_records::IdentityDoc>(&doc, |s| {
            s.signature = flipped_signature(&s.signature, half);
        });
        let bad_list = tampered::<wire_records::DeviceList>(&list, |s| {
            s.signature = flipped_signature(&s.signature, half);
        });
        let bad_profile = tampered::<wire_records::Profile>(&profile, |s| {
            s.signature = flipped_signature(&s.signature, half);
        });
        assert_eq!(
            VerifiedIdentityDoc::verify(&bad_doc, keys.account_id(), None, None),
            Err(RecordError::InvalidSignature)
        );
        assert_eq!(
            VerifiedDeviceList::verify(&bad_list, keys, None),
            Err(RecordError::InvalidSignature)
        );
        assert_eq!(
            VerifiedProfile::verify(&bad_profile, keys, None),
            Err(RecordError::InvalidSignature)
        );
    }
}

#[test]
fn a_changed_field_is_refused_on_every_record() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let keys = signer.keys();
    let doc = signer.identity_doc(1, networks(), None).expect("signed");
    let fewer_networks = tampered::<wire_records::IdentityDoc>(&doc, |signed| {
        signed.fields.network_ids.pop();
    });
    assert_eq!(
        VerifiedIdentityDoc::verify(&fewer_networks, keys.account_id(), None, None),
        Err(RecordError::InvalidSignature)
    );
    let list = signer.device_list_for_tests(1, &devices()).expect("signed");
    let unrevoked = tampered::<wire_records::DeviceList>(&list, |signed| {
        for entry in &mut signed.fields.devices {
            entry.state = wire_records::DeviceState::Listed;
        }
    });
    assert_eq!(
        VerifiedDeviceList::verify(&unrevoked, keys, None),
        Err(RecordError::InvalidSignature)
    );
    let profile = signer.profile(1, named("Alice"), None).expect("signed");
    let renamed = tampered::<wire_records::Profile>(&profile, |signed| {
        signed.fields.display_name = "Mallory".to_owned();
    });
    assert_eq!(
        VerifiedProfile::verify(&renamed, keys, None),
        Err(RecordError::InvalidSignature)
    );
}

/// One byte of the bio changed after signing: the bio is inside both signatures,
/// so a layout that left it out would verify the changed record.
#[test]
fn a_bio_byte_changed_after_signing_is_refused() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let keys = signer.keys();
    let content = ProfileContent {
        bio: "Courier of notes".to_owned(),
        ..named("Alice")
    };
    let profile = signer.profile(1, content, None).expect("signed");
    assert!(VerifiedProfile::verify(&profile, keys, None).is_ok());
    let changed = tampered::<wire_records::Profile>(&profile, |signed| {
        signed.fields.bio = "Courier of notez".to_owned();
    });
    assert_eq!(
        VerifiedProfile::verify(&changed, keys, None),
        Err(RecordError::InvalidSignature)
    );
}

/// A verified profile and its content print lengths and flags, never the name or
/// the bio of a contact (personal text from the network).
#[test]
fn the_debug_form_of_a_profile_content_and_a_verified_profile_prints_no_text() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let content = ProfileContent {
        display_name: "SENTINEL-NAME".to_owned(),
        bio: "SENTINEL-BIO text".to_owned(),
        avatar_thumbnail: Some(avatar_thumbnail()),
        ..ProfileContent::default()
    };
    let profile = signer.profile(1, content.clone(), None).expect("signed");
    let verified = VerifiedProfile::verify(&profile, signer.keys(), None).expect("verifies");
    let printed = [format!("{content:?}"), format!("{verified:?}")];
    for text in &printed {
        assert!(!text.contains("SENTINEL"), "{text}");
        assert!(text.contains("display_name_len: 13"), "{text}");
        assert!(text.contains("bio_len: 17"), "{text}");
    }
}

/// The order `L` of the Ed25519 group (RFC 8032 section 5.1), little-endian.
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// `R || s + L` for `R || s` (sign bit kept): the second encoding of the same
/// `XEdDSA` signature that libsignal alone accepts.
fn add_group_order(signature: &[u8; 64]) -> [u8; 64] {
    let sign_bit = signature[63] & 0x80;
    let mut out = *signature;
    out[63] &= 0x7f;
    let mut carry = 0_u16;
    for (byte, order_byte) in out[32..].iter_mut().zip(GROUP_ORDER_LE) {
        let sum = u16::from(*byte) + u16::from(order_byte) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    out[63] |= sign_bit;
    out
}

/// The frozen `IdentityDoc` with
/// `s + L` in its classical signature is refused, so a record has one
/// encoding of its signatures.
#[test]
fn the_frozen_identity_doc_with_s_plus_l_in_its_classical_signature_is_refused() {
    let vectors = crate::vector_files::IDENTITY_RECORDS;
    let encoded = vectors
        .lines()
        .find_map(|line| line.strip_prefix("identity_doc.encoded = "))
        .expect("vector");
    let bytes = from_hex(encoded);
    let alice = Account::of(SEED_V1);
    let expected = account_id(&alice);
    assert!(VerifiedIdentityDoc::verify(&bytes, &expected, None, None).is_ok());
    let malleated = tampered::<wire_records::IdentityDoc>(&bytes, |signed| {
        signed.signature = RecordSignature::new(
            add_group_order(signed.signature.classical()),
            Box::new(*signed.signature.post_quantum()),
        );
    });
    assert_eq!(
        VerifiedIdentityDoc::verify(&malleated, &expected, None, None),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn a_record_with_only_one_of_the_two_signatures_is_refused() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let profile = signer.profile(1, named("Alice"), None).expect("signed");
    let record = Signed::<wire_records::Profile>::decode(&profile).expect("decodes");
    for (classical, post_quantum) in [
        (record.signature.classical().to_vec(), Vec::new()),
        (Vec::new(), record.signature.post_quantum().to_vec()),
    ] {
        let stripped = wire_records::wire::Profile {
            account_id: record.fields.account_id.to_vec(),
            version: 1,
            display_name: "Alice".to_owned(),
            classical_signature: classical,
            post_quantum_signature: post_quantum,
            ..Default::default()
        };
        let bytes = prost_encode(&stripped);
        assert!(matches!(
            VerifiedProfile::verify(&bytes, signer.keys(), None),
            Err(RecordError::Encoding(RecordEncodingError::FieldLength {
                field: RecordField::ClassicalSignature | RecordField::PostQuantumSignature,
                ..
            }))
        ));
    }
}

/// The protobuf of `message`, built by hand from a valid record because
/// `prost` is not a dependency of this crate, so a record can carry one
/// signature field only (`Signed::encode` cannot produce that).
fn prost_encode(message: &wire_records::wire::Profile) -> Vec<u8> {
    let signed_shape = Signed {
        fields: wire_records::Profile {
            account_id: message.account_id.clone().try_into().expect("32 bytes"),
            version: message.version,
            display_name: message.display_name.clone(),
            bio: message.bio.clone(),
            avatar_thumbnail: None,
            banner_thumbnail: None,
            avatar_original: None,
            banner_original: None,
            extras: RecordExtras::empty(),
        },
        signature: RecordSignature::new([0; 64], Box::new([0; PQ_SIGNATURE_LEN])),
    };
    // Encode a full record, then rebuild the signature fields by hand: the
    // signatures are fields 8 and 9, both length-delimited, followed only by
    // the `format` varint (field 10; no capability and no extension).
    let mut bytes = signed_shape.encode().expect("encodes");
    let format_field = [10 << 3, u8::try_from(RECORD_FORMAT).expect("one byte")];
    let full_signatures = 2 + 64 + 3 + PQ_SIGNATURE_LEN; // tag+len+bytes, tag+2-byte len+bytes
    assert!(bytes.ends_with(&format_field), "format is the last field");
    bytes.truncate(bytes.len() - full_signatures - format_field.len());
    append_bytes_field(&mut bytes, 8, &message.classical_signature);
    append_bytes_field(&mut bytes, 9, &message.post_quantum_signature);
    bytes.extend_from_slice(&format_field);
    bytes
}

/// Appends a protobuf length-delimited field; omitted when empty, as proto3 does.
fn append_bytes_field(bytes: &mut Vec<u8>, field: u8, value: &[u8]) {
    if value.is_empty() {
        return;
    }
    bytes.push(field << 3 | 2);
    let mut len = value.len();
    while len >= 0x80 {
        bytes.push(u8::try_from(len & 0x7f).expect("7 bits") | 0x80);
        len >>= 7;
    }
    bytes.push(u8::try_from(len).expect("7 bits"));
    bytes.extend_from_slice(value);
}

#[test]
fn a_pq_key_swapped_into_an_identity_doc_is_refused() {
    let alice = Account::of(SEED_V1);
    let mallory = Account::of(SEED_V2);
    let bytes = alice
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    // Mallory replaces the PQ key and the PQ signature with his own, over the
    // changed fields, and keeps Alice's classical signature. The `AccountId`
    // commits to the PQ key, so the keys no longer hash to Alice's account and
    // the doc is refused before any signature (spec section 3.13.7). Naming
    // another account means changing `account_id`, which the classical
    // signature covers too.
    let mallory_doc = mallory
        .signer()
        .identity_doc(1, networks(), None)
        .expect("signed");
    let mallory_signed = Signed::<wire_records::IdentityDoc>::decode(&mallory_doc).expect("ok");
    let swapped = tampered::<wire_records::IdentityDoc>(&bytes, |signed| {
        signed.fields.identity_pq_public_key = mallory_signed.fields.identity_pq_public_key.clone();
        signed.signature = RecordSignature::new(
            *signed.signature.classical(),
            Box::new(*mallory_signed.signature.post_quantum()),
        );
    });
    assert_eq!(
        VerifiedIdentityDoc::verify(&swapped, &account_id(&alice), None, None),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn an_identity_doc_with_a_pq_key_other_than_the_pinned_one_is_refused() {
    let alice = Account::of(SEED_V1);
    let mallory = Account::of(SEED_V2);
    let bytes = alice
        .signer()
        .identity_doc(2, networks(), None)
        .expect("signed");
    let pinned = alice.signer().keys().identity_pq_public_key().clone();
    let other = mallory.signer().keys().identity_pq_public_key().clone();
    assert!(VerifiedIdentityDoc::verify(&bytes, &account_id(&alice), Some(&pinned), None).is_ok());
    assert_eq!(
        VerifiedIdentityDoc::verify(&bytes, &account_id(&alice), Some(&other), None),
        Err(RecordError::PinnedKeyChanged)
    );
}

#[test]
fn another_accounts_records_are_refused_under_this_accounts_keys() {
    let alice = Account::of(SEED_V1);
    let mallory = Account::of(SEED_V2);
    let alice_keys = alice.signer().keys().clone();
    let list = mallory
        .signer()
        .device_list_for_tests(1, &devices())
        .expect("signed");
    assert_eq!(
        VerifiedDeviceList::verify(&list, &alice_keys, None),
        Err(RecordError::WrongAccount)
    );
    // Relabelled as Alice's: the signatures are Mallory's.
    let relabelled = tampered::<wire_records::DeviceList>(&list, |signed| {
        signed.fields.account_id = *alice_keys.account_id().as_bytes();
    });
    assert_eq!(
        VerifiedDeviceList::verify(&relabelled, &alice_keys, None),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn a_signature_of_one_record_kind_does_not_verify_on_another() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let profile = signer.profile(1, named("Alice"), None).expect("signed");
    let profile_signature = Signed::<wire_records::Profile>::decode(&profile)
        .expect("decodes")
        .signature;
    let list = signer
        .device_list_for_tests(1, &DeviceSet::new())
        .expect("signed");
    let moved = tampered::<wire_records::DeviceList>(&list, |signed| {
        signed.signature = profile_signature;
    });
    assert_eq!(
        VerifiedDeviceList::verify(&moved, signer.keys(), None),
        Err(RecordError::InvalidSignature)
    );
}

#[test]
fn records_verify_against_the_keys_of_a_verified_identity_doc() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let doc_bytes = signer.identity_doc(1, networks(), None).expect("signed");
    let doc =
        VerifiedIdentityDoc::verify(&doc_bytes, &account_id(&alice), None, None).expect("verifies");
    let keys: &AccountKeys = doc.keys();
    assert_eq!(keys, signer.keys());
    let names: Vec<&[u8]> = doc.network_ids().iter().map(NetworkId::as_bytes).collect();
    assert_eq!(names, [b"family".as_slice(), b"public".as_slice()]);

    let list = signer.device_list_for_tests(1, &devices()).expect("signed");
    let verified = VerifiedDeviceList::verify(&list, keys, None).expect("verifies");
    assert_eq!(verified.devices().statuses(), devices().statuses());
    assert_eq!(verified.account_id(), keys.account_id());

    let original = vec![0x5a; 70_000];
    let content = ProfileContent {
        display_name: "Alice Ω".to_owned(),
        bio: "Courier of notes.\nSecond line Ω".to_owned(),
        avatar_thumbnail: Some(avatar_thumbnail()),
        banner_thumbnail: Some(wire_records::Thumbnail {
            format: ImageFormat::Webp,
            width: 768,
            height: 256,
            image: WEBP_BYTES.to_vec(),
        }),
        avatar_original: Some(
            image_reference(ImageFormat::Webp, 800, 800, &original).expect("fits"),
        ),
        banner_original: None,
    };
    let profile = signer.profile(1, content.clone(), None).expect("signed");
    let verified = VerifiedProfile::verify(&profile, keys, None).expect("verifies");
    assert_eq!(verified.content(), &content);
    assert_eq!(verified.account_id(), keys.account_id());
    let reference = verified.content().avatar_original.expect("present");
    assert!(original_matches(&reference, &original));
}

#[test]
fn a_non_canonical_device_key_is_refused() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let list = signer.device_list_for_tests(1, &devices()).expect("signed");
    let aliased = tampered::<wire_records::DeviceList>(&list, |signed| {
        signed.fields.devices[0].auth_public_key[32] |= 0x80;
    });
    assert_eq!(
        VerifiedDeviceList::verify(&aliased, signer.keys(), None),
        Err(RecordError::InvalidKey)
    );
}

#[test]
fn an_original_descriptor_matches_only_its_own_bytes() {
    let original = b"original banner bytes";
    let reference = image_reference(ImageFormat::Webp, 1800, 600, original).expect("fits");
    assert_eq!(reference.format, ImageFormat::Webp);
    assert_eq!(reference.byte_length, 21);
    assert!(original_matches(&reference, original));
    assert!(!original_matches(&reference, b"original banner bytez"));
    assert!(!original_matches(&reference, b"original banner byte"));
    assert_eq!(
        image_reference(ImageFormat::Webp, 1, 1, b""),
        Err(RecordError::InvalidImage)
    );
}

#[test]
fn the_signer_refuses_a_profile_over_its_caps() {
    let alice = Account::of(SEED_V1);
    let long_name = "n".repeat(wire_records::MAX_DISPLAY_NAME_BYTES + 1);
    assert!(matches!(
        alice.signer().profile(1, named(&long_name), None),
        Err(RecordError::Encoding(RecordEncodingError::FieldLength {
            field: RecordField::DisplayName,
            ..
        }))
    ));
    let wrong_size = ProfileContent {
        avatar_thumbnail: Some(wire_records::Thumbnail {
            width: 191,
            ..avatar_thumbnail()
        }),
        ..named("Alice")
    };
    assert_eq!(
        alice.signer().profile(1, wrong_size, None),
        Err(RecordError::Encoding(
            RecordEncodingError::InvalidDimensions {
                field: RecordField::AvatarThumbnail,
                width: 191,
                height: 192
            }
        ))
    );
}

// ------------------------------------------------- merge, signed

#[test]
fn a_merged_device_list_is_signed_as_the_next_version_and_keeps_every_revocation() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let keys = signer.keys();

    // Both views know device 1 and device 3 (key V3). The phone revokes V3
    // and gives id 3 to a new device (key D4); the laptop does not know yet.
    let mut laptop_view = DeviceSet::new();
    laptop_view
        .add(device(1), device_key(SEED_V2))
        .expect("free");
    laptop_view
        .add(device(3), device_key(SEED_V3))
        .expect("free");
    let mut phone_view = laptop_view.clone();
    phone_view.revoke(&device_key(SEED_V3)).expect("listed");
    phone_view
        .add(device(3), device_key(SEED_D4))
        .expect("id free again");

    let laptop = VerifiedDeviceList::verify(
        &signer
            .device_list_for_tests(6, &laptop_view)
            .expect("signed"),
        keys,
        None,
    )
    .expect("verifies");
    let phone = VerifiedDeviceList::verify(
        &signer
            .device_list_for_tests(4, &phone_view)
            .expect("signed"),
        keys,
        None,
    )
    .expect("verifies");
    let (merged, version) = laptop.merge(&phone).expect("same account");
    assert_eq!(version, 7);
    assert_eq!(
        merged.status(&device_key(SEED_V3)),
        Some(DeviceStatus::Revoked(device(3)))
    );
    assert_eq!(
        merged.active(),
        vec![
            (device(1), device_key(SEED_V2)),
            (device(3), device_key(SEED_D4))
        ]
    );
    let merged_bytes = signer
        .device_list_for_tests(version, &merged)
        .expect("signed");
    let verified = VerifiedDeviceList::verify(&merged_bytes, keys, Some(&laptop)).expect("newer");
    assert_eq!(verified.devices(), &merged);
    assert_eq!(verified.devices().revoked(), vec![device_key(SEED_V3)]);
}

/// A contact that holds v4 (V3
/// revoked, id 3 given to D4) and then receives an unmerged v6 that still
/// lists V3 must keep V3 revoked: it joins, it never replaces.
#[test]
fn a_contact_joins_a_newer_unmerged_list_and_never_gets_a_revoked_key_back() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let keys = signer.keys();
    let mut laptop_view = DeviceSet::new();
    laptop_view
        .add(device(1), device_key(SEED_V2))
        .expect("free");
    laptop_view
        .add(device(3), device_key(SEED_V3))
        .expect("free");
    let mut phone_view = laptop_view.clone();
    phone_view.revoke(&device_key(SEED_V3)).expect("listed");
    phone_view
        .add(device(3), device_key(SEED_D4))
        .expect("id free again");
    let v4 = signer
        .device_list_for_tests(4, &phone_view)
        .expect("signed");
    let v6 = signer
        .device_list_for_tests(6, &laptop_view)
        .expect("signed");

    let held = VerifiedDeviceList::verify(&v4, keys, None).expect("verifies");
    assert_eq!(
        held.active_device(device(3)).map(|d| *d.key()),
        Some(device_key(SEED_D4))
    );
    let joined = VerifiedDeviceList::verify(&v6, keys, Some(&held)).expect("newer");
    assert_eq!(joined.version(), 6);
    assert_eq!(
        joined.devices().status(&device_key(SEED_V3)),
        Some(DeviceStatus::Revoked(device(3)))
    );
    assert_ne!(
        joined.active_device(device(3)).map(|d| *d.key()),
        Some(device_key(SEED_V3)),
        "the revoked key must not hold id 3 again"
    );
    // Control: what replacing would give, the bug this test guards against.
    let replaced = VerifiedDeviceList::verify(&v6, keys, None).expect("verifies");
    assert_eq!(
        replaced.active_device(device(3)).map(|d| *d.key()),
        Some(device_key(SEED_V3))
    );
    // And an older list is still refused, whatever it lists.
    assert_eq!(
        VerifiedDeviceList::verify(&v4, keys, Some(&joined)),
        Err(RecordError::NotNewer {
            received: 4,
            known: 6
        })
    );
}

/// At the cap, a contact whose join would pass `MAX_DEVICE_ENTRIES` keeps
/// its list, applies every revocation of the received one and adds nothing: a
/// revocation is never lost.
#[test]
fn a_contact_at_the_cap_still_applies_every_revocation() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let fresh: Vec<DeviceAuthPublicKey> = (0..=wire_records::MAX_DEVICE_ENTRIES)
        .map(|_| mothers::device_auth_public_key())
        .collect();
    let (last, extra) = (
        fresh[wire_records::MAX_DEVICE_ENTRIES - 1],
        fresh[wire_records::MAX_DEVICE_ENTRIES],
    );
    // Held: the cap, all revoked but the last, which is active under id 2.
    let mut held_set = DeviceSet::new();
    for key in &fresh[..wire_records::MAX_DEVICE_ENTRIES - 1] {
        held_set.add(device(1), *key).expect("under the cap");
        held_set.revoke(key).expect("listed");
    }
    held_set.add(device(2), last).expect("last free entry");
    // Received: a list that dropped the first entry, revokes `last` and adds
    // `extra`; the union would have one entry more than the cap.
    let mut received_set = DeviceSet::new();
    for key in &fresh[1..wire_records::MAX_DEVICE_ENTRIES - 1] {
        received_set.add(device(1), *key).expect("under the cap");
        received_set.revoke(key).expect("listed");
    }
    received_set.add(device(2), last).expect("free");
    received_set.revoke(&last).expect("listed");
    received_set.add(device(2), extra).expect("id free again");

    let held = VerifiedDeviceList::verify(
        &signer.device_list_for_tests(1, &held_set).expect("signed"),
        signer.keys(),
        None,
    )
    .expect("verifies");
    let received = signer
        .device_list_for_tests(2, &received_set)
        .expect("signed");
    let joined = VerifiedDeviceList::verify(&received, signer.keys(), Some(&held)).expect("newer");
    assert_eq!(joined.version(), 2);
    assert_eq!(
        joined.devices().status(&last),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(joined.devices().status(&extra), None);
    assert_eq!(joined.active_device(device(2)), None);
}

#[test]
fn a_known_list_of_another_account_is_refused() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let bob_list = known_device_list(&bob.signer(), 1);
    let alice_list = alice
        .signer()
        .device_list_for_tests(2, &devices())
        .expect("signed");
    assert_eq!(
        VerifiedDeviceList::verify(&alice_list, alice.signer().keys(), Some(&bob_list)),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn lists_of_two_accounts_do_not_merge() {
    let alice = Account::of(SEED_V1);
    let bob = Account::of(SEED_V2);
    let alice_list = VerifiedDeviceList::verify(
        &alice
            .signer()
            .device_list_for_tests(1, &devices())
            .expect("signed"),
        alice.signer().keys(),
        None,
    )
    .expect("verifies");
    let bob_list = VerifiedDeviceList::verify(
        &bob.signer()
            .device_list_for_tests(1, &devices())
            .expect("signed"),
        bob.signer().keys(),
        None,
    )
    .expect("verifies");
    assert_eq!(alice_list.merge(&bob_list), Err(RecordError::WrongAccount));
}

#[test]
fn a_list_at_the_last_version_cannot_be_merged() {
    let alice = Account::of(SEED_V1);
    let signer = alice.signer();
    let last = VerifiedDeviceList::verify(
        &signer
            .device_list_for_tests(u64::MAX, &devices())
            .expect("signed"),
        signer.keys(),
        None,
    )
    .expect("verifies");
    assert_eq!(last.merge(&last), Err(RecordError::VersionExhausted));
}

#[test]
fn a_held_id_or_a_listed_key_cannot_be_added_and_a_revoked_holders_id_can() {
    let mut set = devices();
    // Id 1 is held by an active key.
    assert_eq!(
        set.add(device(1), device_key(SEED_V1)),
        Err(RecordError::DeviceIdTaken(1))
    );
    // V3 was revoked: never again, under its id or another.
    for id in [2, 9] {
        assert_eq!(
            set.add(device(id), device_key(SEED_V3)),
            Err(RecordError::DeviceKeyKnown)
        );
    }
    // V2 is listed: not a second time under another id.
    assert_eq!(
        set.add(device(9), device_key(SEED_V2)),
        Err(RecordError::DeviceKeyKnown)
    );
    assert_eq!(
        set.status(&device_key(SEED_D4)),
        Some(DeviceStatus::Active(device(2)))
    );
    assert_eq!(set.status(&device_key(SEED_V1)), None);
}

// ------------------------------------------------- frozen vectors

/// The committed records of `tests/vectors/identity_records.txt`, a byte-identical
/// copy of `crates/proto/tests/vectors/identity_records.txt` (a crate reads only its
/// own files, guard `source-scope`; the oracle script checks the two are equal)
/// were signed once by the `SEED_V1` account, regenerated under `AccountId` v2
/// (spec section 3.13.7) and ML-DSA-87. They verify under the account of both
/// keys of that seed, so the encoding, the signed layouts and both signature
/// schemes are pinned.
#[test]
fn the_frozen_record_vectors_verify_under_the_seed_v1_account() {
    let vectors = crate::vector_files::IDENTITY_RECORDS;
    let value = |name: &str| -> Vec<u8> {
        let prefix = format!("{name} = ");
        let line = vectors
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("vector {name}"));
        from_hex(&line[prefix.len()..])
    };
    let alice = Account::of(SEED_V1);
    let expected_account = *alice.signer().keys().account_id();
    assert_eq!(hex(&value("account_id")), ACCOUNT_ID_VECTOR_1);
    let doc = VerifiedIdentityDoc::verify(
        &value("identity_doc.encoded"),
        &expected_account,
        None,
        None,
    )
    .expect("frozen IdentityDoc verifies");
    assert_eq!(doc.keys(), alice.signer().keys());
    let list = VerifiedDeviceList::verify(&value("device_list.encoded"), doc.keys(), None)
        .expect("frozen DeviceList verifies");
    assert_eq!(list.devices().statuses(), devices().statuses());
    let profile = VerifiedProfile::verify(&value("profile.encoded"), doc.keys(), None)
        .expect("frozen Profile verifies");
    assert_eq!(profile.content(), &vector_profile());
    for verified in [doc.extras(), list.extras(), profile.extras()] {
        assert_eq!(verified, &RecordExtras::empty());
    }

    let doc_extras = VerifiedIdentityDoc::verify(
        &value("identity_doc_extras.encoded"),
        &expected_account,
        None,
        None,
    )
    .expect("frozen IdentityDoc with extras verifies");
    assert_eq!(doc_extras.network_ids(), doc.network_ids());
    let list_extras =
        VerifiedDeviceList::verify(&value("device_list_extras.encoded"), doc.keys(), None)
            .expect("frozen DeviceList with extras verifies");
    assert_eq!(list_extras.devices().statuses(), devices().statuses());
    let profile_extras =
        VerifiedProfile::verify(&value("profile_extras.encoded"), doc.keys(), None)
            .expect("frozen Profile with extras verifies");
    assert_eq!(profile_extras.content(), &vector_profile());
    for verified in [
        doc_extras.extras(),
        list_extras.extras(),
        profile_extras.extras(),
    ] {
        assert_eq!(verified, &vector_extras());
    }

    let compacted =
        VerifiedDeviceList::verify(&value("device_list_compacted.encoded"), doc.keys(), None)
            .expect("frozen compacted DeviceList verifies");
    assert_eq!(compacted.version(), COMPACTED_VERSION);
    assert_eq!(compacted.devices().floor(), COMPACTED_FLOOR);
    assert_eq!(compacted.devices().compacted_count(), COMPACTED_COUNT);
    assert_eq!(compacted.devices().statuses(), devices().statuses());
    for (seed, added_at) in COMPACTED_ADDED_AT {
        assert_eq!(
            compacted.devices().added_at(&device_key(seed)),
            Some(added_at)
        );
    }
}

/// The checkpoint of the `device_list_compacted` vector (spec §3.10.3): the
/// devices of [`devices`] at version 9 under floor 6 after two dropped
/// tombstones, device 1 first listed below the floor (allowed: the floor
/// revokes only what the list omits), the tombstone at the floor.
const COMPACTED_VERSION: u64 = 9;
const COMPACTED_FLOOR: u64 = 6;
const COMPACTED_COUNT: u32 = 2;
const COMPACTED_ADDED_AT: [(&[u8; 64], u64); 3] = [(SEED_V2, 1), (SEED_V3, 6), (SEED_D4, 7)];

/// The fields of the `device_list_compacted` vector, from the signer's list.
fn compacted_fields(list: &wire_records::DeviceList) -> wire_records::DeviceList {
    let mut devices = list.devices.clone();
    for entry in &mut devices {
        entry.added_at = COMPACTED_ADDED_AT
            .iter()
            .find(|(seed, _)| device_key(seed).serialize() == entry.auth_public_key)
            .map(|(_, added_at)| *added_at)
            .expect("a key of the vector");
    }
    wire_records::DeviceList {
        version: COMPACTED_VERSION,
        floor: COMPACTED_FLOOR,
        compacted_count: COMPACTED_COUNT,
        devices,
        ..list.clone()
    }
}

/// The `Profile` content of the frozen vectors: both thumbnails, a reference
/// to an avatar original, no banner original.
fn vector_profile() -> ProfileContent {
    ProfileContent {
        display_name: "Alice".to_owned(),
        bio: "Courier of notes.\nSecond line \u{3a9}".to_owned(),
        avatar_thumbnail: Some(avatar_thumbnail()),
        banner_thumbnail: Some(wire_records::Thumbnail {
            format: ImageFormat::Webp,
            width: 768,
            height: 256,
            image: WEBP_BYTES.to_vec(),
        }),
        avatar_original: Some(
            image_reference(ImageFormat::Webp, 1024, 1024, b"original avatar bytes").expect("fits"),
        ),
        banner_original: None,
    }
}

/// The extras of the `<record>_extras` vectors: two unknown capabilities (the
/// second over three varint bytes) and one unknown non-critical extension
/// (spec §3.10.3).
fn vector_extras() -> RecordExtras {
    let extension = Extension::new(5, false, b"op\x00\xff".to_vec()).expect("valid extension");
    RecordExtras::new(vec![3, 70_000], vec![extension]).expect("valid extras")
}

/// The record of `fields` with both signatures of `alice` over its signed
/// message, encoded by `encode`: the signers write no extras of their own, so
/// the vectors with extras are signed over their fields directly.
fn dual_signed<F: IdentityRecordFields>(
    alice: &Account,
    fields: F,
    encode: fn(&Signed<F>) -> Result<Vec<u8>, RecordEncodingError>,
) -> Vec<u8> {
    let message = fields.signed_message().expect("valid");
    let signature = dual_sign(
        alice.identity(),
        alice.identity_pq(),
        F::DOMAIN,
        &message[F::DOMAIN.as_bytes().len()..],
    )
    .expect("signs");
    let signature =
        RecordSignature::new(*signature.classical(), Box::new(*signature.post_quantum()));
    encode(&Signed { fields, signature }).expect("encodes")
}

/// The seven frozen records: each kind as the signer writes it, then the same
/// fields with [`vector_extras`], then the list with a checkpoint.
fn vector_records(alice: &Account) -> [(&'static str, Vec<u8>, Vec<u8>); 7] {
    let signer = alice.signer();
    let doc = signer.identity_doc(1, networks(), None).expect("signed");
    let list = signer.device_list_for_tests(2, &devices()).expect("signed");
    let profile = signer.profile(3, vector_profile(), None).expect("signed");
    let doc_fields = Signed::<wire_records::IdentityDoc>::decode(&doc)
        .expect("decodes")
        .fields;
    let list_fields = Signed::<wire_records::DeviceList>::decode(&list)
        .expect("decodes")
        .fields;
    let profile_fields = Signed::<wire_records::Profile>::decode(&profile)
        .expect("decodes")
        .fields;
    let doc_extras = dual_signed(
        alice,
        wire_records::IdentityDoc {
            extras: vector_extras(),
            ..doc_fields.clone()
        },
        Signed::<wire_records::IdentityDoc>::encode,
    );
    let list_extras = dual_signed(
        alice,
        wire_records::DeviceList {
            extras: vector_extras(),
            ..list_fields.clone()
        },
        Signed::<wire_records::DeviceList>::encode,
    );
    let profile_extras = dual_signed(
        alice,
        wire_records::Profile {
            extras: vector_extras(),
            ..profile_fields.clone()
        },
        Signed::<wire_records::Profile>::encode,
    );
    let list_compacted = dual_signed(
        alice,
        compacted_fields(&list_fields),
        Signed::<wire_records::DeviceList>::encode,
    );
    let message = |bytes: &[u8], kind: &str| -> Vec<u8> {
        match kind {
            "identity_doc" => Signed::<wire_records::IdentityDoc>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
            "device_list" => Signed::<wire_records::DeviceList>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
            _ => Signed::<wire_records::Profile>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
        }
        .expect("valid")
    };
    [
        ("identity_doc", message(&doc, "identity_doc"), doc),
        ("device_list", message(&list, "device_list"), list),
        ("profile", message(&profile, "profile"), profile),
        (
            "identity_doc_extras",
            message(&doc_extras, "identity_doc"),
            doc_extras,
        ),
        (
            "device_list_extras",
            message(&list_extras, "device_list"),
            list_extras,
        ),
        (
            "profile_extras",
            message(&profile_extras, "profile"),
            profile_extras,
        ),
        (
            "device_list_compacted",
            message(&list_compacted, "device_list"),
            list_compacted,
        ),
    ]
}

/// Writes the vectors for the file above (run once by hand with `--ignored
/// --nocapture`; the signatures are randomized, so each run differs and the
/// committed file is the frozen one).
#[test]
#[ignore = "generator for the identity_records.txt vector files"]
fn print_record_vectors() {
    let alice = Account::of(SEED_V1);
    println!(
        "account_id = {}",
        hex(alice.signer().keys().account_id().as_bytes())
    );
    for (name, message, bytes) in vector_records(&alice) {
        println!("{name}.signed = {}", hex(&message));
        println!("{name}.encoded = {}", hex(&bytes));
    }
}
