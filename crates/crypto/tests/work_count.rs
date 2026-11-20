// SPDX-License-Identifier: AGPL-3.0-only
//! The `work_count` seam (card PS-652): exact counts of signature checks,
//! canonical key checks and hashed bytes, through the public API with real
//! keys and real signatures. Every hook of `src/work_count.rs` is shown to
//! fire here, so a mutant that drops one, or plants an extra verification,
//! fails a test. Each signature check is counted on its refused path too (a
//! signature that does not hold still costs its check), so a hook moved after
//! the result fails a test as well. Built only with the `test-support`
//! feature.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::account::{AccountId, IdentityPqKeyHash, PQ_KEY_HASH_LEN};
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::device_fingerprint::DeviceFingerprint;
use pigeon_crypto::dual_signature::{DualSignature, dual_sign, dual_verify};
use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_crypto::identity_records::profile::{image_reference, original_matches};
use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, VerifiedPrekeyBatch, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::safety_number::SafetyNumber;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::first_message::HeldSessions;
use pigeon_crypto::work_count::{self, NO_WORK, WorkCounts};
use pigeon_proto::identity_records::ImageFormat;
use pigeon_proto::mailbox_id::MailboxId;
use support::{Peer, SEED_V1, SEED_V2, clock};

/// A test-only dual-signature domain. It deliberately does not start with
/// `pigeon.`, so the workspace registry of `pigeon.` literals (the `pigeon-proto`
/// test `every_pigeon_literal_in_the_workspace_is_registered`) does not see it.
const DOMAIN: &[u8] = b"test.work-count.v1";
const FIELDS: &[u8] = b"record fields";
/// The prefixes that spec section 3.13.7, ADR 0021 sections 2.1 and 2.7, ADR
/// 0025 section 2.4, ADR 0011 section 2.6 and ADR 0001 section 2.10 hash in
/// front of their inputs.
const ACCOUNT_ID_PREFIX: &[u8] = b"pigeon.account-id.v2";
const PQ_KEY_HASH_PREFIX: &[u8] = b"pigeon.identity-pq-key-hash.v1";
/// The linking temporary id keeps the classical-only formula (spec section 3.13.7).
const TEMPORARY_ID_PREFIX: &[u8] = b"pigeon.account-id.v1";
/// The key kind byte in front of the ML-DSA-87 key and of its hash.
const KIND_BYTE_LEN: usize = 1;
const MAILBOX_ID_PREFIX: &[u8] = b"pigeon.mailbox-id.v1";
const INTRO_QUEUE_KEY_PREFIX: &[u8] = b"pigeon.intro-queue-key.v1";
const LINKING_FINGERPRINT_PREFIX: &[u8] = b"pigeon.linking-fingerprint.v1";
const DEVICE_ADDRESS_PREFIX: &[u8] = b"pigeon.device-address.v1";
const DEVICE_FINGERPRINT_PREFIX: &[u8] = b"pigeon.device-fingerprint.v1";
/// A serialized curve public key: the type byte and 32 bytes.
const CURVE_KEY_LEN: usize = 33;
/// Offsets in the linking bundle (ADR 0025 section 2.2).
const LINKING_SIGNED_PREKEY_SIGNATURE_AT: usize = 108;
const LINKING_BUNDLE_SIGNATURE_AT: usize = 1817;
const LINKING_CREATED_AT_MS: u64 = 1_700_000_000_000;
const NODE_PEER_ID: &[u8] = &[0x12, 0x20, 0xAA, 0xBB, 0xCC, 0xDD];

/// The group order `L` of edwards25519, little-endian (RFC 8032 section 5.1).
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const ONE_CLASSICAL_CHECK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    ..NO_WORK
};

const ONE_KEY_CHECK: WorkCounts = WorkCounts {
    canonical_key_checks: 1,
    ..NO_WORK
};

const fn hashed(bytes: usize) -> WorkCounts {
    WorkCounts {
        hashed_bytes: bytes,
        ..NO_WORK
    }
}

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

/// Runs `step` with the counts of this thread cleared before, and returns
/// the step's own counts.
fn counted<T>(step: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let value = step();
    (value, work_count::take())
}

struct DualFixture {
    public: IdentityPublicKey,
    public_pq: IdentityPqPublicKey,
    signature: DualSignature,
}

fn dual_fixture() -> DualFixture {
    let seed = Seed::from_provisioning(SEED_V1).expect("canonical test seed");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq identity");
    DualFixture {
        signature: dual_sign(&identity, &identity_pq, DOMAIN, FIELDS).expect("signs"),
        public: identity.public_key().expect("public key"),
        public_pq: identity_pq.public_key().expect("pq public key"),
    }
}

fn dual_check(
    fixture: &DualFixture,
    pinned: Option<&IdentityPqPublicKey>,
    signature: &DualSignature,
) -> WorkCounts {
    counted(|| {
        dual_verify(
            &fixture.public,
            &fixture.public_pq,
            pinned,
            DOMAIN,
            FIELDS,
            signature,
        )
    })
    .1
}

#[test]
fn take_returns_the_counts_once_and_reset_clears_them() {
    work_count::reset();
    let _ = BlobDigest::of(&[0; 10]);
    assert_eq!(work_count::take(), hashed(10));
    assert_eq!(work_count::take(), NO_WORK);
    let _ = BlobDigest::of(&[0; 10]);
    work_count::reset();
    assert_eq!(work_count::take(), NO_WORK);
}

#[test]
fn work_on_another_thread_is_not_counted_on_this_one() {
    work_count::reset();
    let other = std::thread::spawn(|| {
        work_count::reset();
        let _ = BlobDigest::of(&[0; 64]);
        work_count::take()
    })
    .join()
    .expect("the thread ends");
    assert_eq!(other, hashed(64));
    assert_eq!(work_count::take(), NO_WORK);
}

#[test]
fn a_valid_dual_signature_costs_one_classical_and_one_post_quantum_check() {
    let fixture = dual_fixture();
    assert_eq!(
        dual_check(&fixture, Some(&fixture.public_pq), &fixture.signature),
        WorkCounts {
            classical_signature_checks: 1,
            post_quantum_signature_checks: 1,
            ..NO_WORK
        }
    );
}

#[test]
fn a_bad_classical_signature_stops_before_the_post_quantum_check() {
    let fixture = dual_fixture();
    let mut classical = *fixture.signature.classical();
    classical[0] ^= 1;
    let forged =
        DualSignature::from_parts(&classical, fixture.signature.post_quantum()).expect("lengths");
    assert_eq!(dual_check(&fixture, None, &forged), ONE_CLASSICAL_CHECK);
}

#[test]
fn a_dual_signature_with_a_non_canonical_scalar_is_refused_before_any_check() {
    let fixture = dual_fixture();
    let malleated = add_group_order(fixture.signature.classical());
    let forged =
        DualSignature::from_parts(&malleated, fixture.signature.post_quantum()).expect("lengths");
    assert_eq!(dual_check(&fixture, None, &forged), NO_WORK);
}

#[test]
fn a_bad_post_quantum_signature_costs_one_classical_and_one_post_quantum_check() {
    let fixture = dual_fixture();
    let mut post_quantum = fixture.signature.post_quantum().to_vec();
    post_quantum[0] ^= 1;
    let forged =
        DualSignature::from_parts(fixture.signature.classical(), &post_quantum).expect("lengths");
    let (result, counts) = counted(|| {
        dual_verify(
            &fixture.public,
            &fixture.public_pq,
            None,
            DOMAIN,
            FIELDS,
            &forged,
        )
    });
    assert!(result.is_err());
    assert_eq!(
        counts,
        WorkCounts {
            classical_signature_checks: 1,
            post_quantum_signature_checks: 1,
            ..NO_WORK
        }
    );
}

#[test]
fn a_changed_pinned_post_quantum_key_is_refused_before_any_check() {
    let fixture = dual_fixture();
    let other = Seed::from_provisioning(SEED_V2)
        .expect("canonical test seed")
        .identity_pq()
        .expect("pq identity")
        .public_key()
        .expect("pq public key");
    assert_eq!(
        dual_check(&fixture, Some(&other), &fixture.signature),
        NO_WORK
    );
}

struct WriteFixture {
    write_public: MailboxWritePublicKey,
    mailbox_id: MailboxId,
    proof: MailboxWriteProof,
    digest: BlobDigest,
}

fn write_fixture() -> WriteFixture {
    let mailbox = MailboxKey::generate_for_tests().expect("mailbox key");
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let mailbox_id = mailbox.public_key().expect("public key").mailbox_id();
    let blob = b"a blob";
    WriteFixture {
        proof: MailboxWriteProof::sign(&write_key, &mailbox_id, 7, blob).expect("signs"),
        write_public: write_key.public_key().expect("public key"),
        digest: BlobDigest::of(blob),
        mailbox_id,
    }
}

#[test]
fn a_write_proof_check_costs_one_classical_check_whether_or_not_it_holds() {
    let fixture = write_fixture();
    let (valid, counts) = counted(|| {
        fixture
            .proof
            .verify(&fixture.write_public, &fixture.mailbox_id, &fixture.digest)
    });
    assert_eq!((valid, counts), (Ok(()), ONE_CLASSICAL_CHECK));
    let other_digest = BlobDigest::of(b"another blob");
    let (wrong, counts) = counted(|| {
        fixture
            .proof
            .verify(&fixture.write_public, &fixture.mailbox_id, &other_digest)
    });
    assert!(wrong.is_err());
    assert_eq!(counts, ONE_CLASSICAL_CHECK);
}

#[test]
fn a_write_proof_with_a_non_canonical_scalar_is_refused_before_the_check() {
    let fixture = write_fixture();
    let malleated = add_group_order(fixture.proof.signature().as_bytes());
    let forged = MailboxWriteProof::from_parts(7, &malleated).expect("length");
    let (result, counts) =
        counted(|| forged.verify(&fixture.write_public, &fixture.mailbox_id, &fixture.digest));
    assert!(result.is_err());
    assert_eq!(counts, NO_WORK);
}

#[test]
fn a_device_signature_check_costs_one_classical_check() {
    let key = DeviceAuthKey::generate_for_tests().expect("random source");
    let public = key.public_key().expect("public key");
    let signature = key.sign(b"challenge").expect("signs");
    let (result, counts) = counted(|| public.verify(b"challenge", &signature));
    assert_eq!((result, counts), (Ok(()), ONE_CLASSICAL_CHECK));
    let malleated =
        DeviceAuthSignature::from_bytes(&add_group_order(signature.as_bytes())).expect("length");
    let (result, counts) = counted(|| public.verify(b"challenge", &malleated));
    assert!(result.is_err());
    assert_eq!(counts, NO_WORK);
}

#[test]
fn a_device_signature_that_does_not_hold_still_costs_one_classical_check() {
    let key = DeviceAuthKey::generate_for_tests().expect("random source");
    let public = key.public_key().expect("public key");
    let signature = key.sign(b"challenge").expect("signs");
    // A canonical scalar over another message: the check runs and refuses.
    let (result, counts) = counted(|| public.verify(b"another challenge", &signature));
    assert!(result.is_err());
    assert_eq!(counts, ONE_CLASSICAL_CHECK);
}

#[test]
fn a_device_bundle_check_costs_three_key_checks_and_three_signature_checks() {
    let peer = Peer::of(SEED_V1, 1);
    let (public, _private) = peer.static_prekeys();
    let wire = peer.sign(&public);
    let (result, counts) = counted(|| peer.verify(&wire));
    assert!(result.is_ok());
    // The identity, device and signed prekey keys; the device signature and the
    // identity's signatures over the signed and the Kyber prekey.
    assert_eq!(
        counts,
        WorkCounts {
            classical_signature_checks: 3,
            canonical_key_checks: 3,
            ..NO_WORK
        }
    );
}

/// The device signature is over the forged bytes, so it holds. The identity's
/// signature over the signed prekey is the one that fails, before the Kyber
/// prekey check: two classical checks after the three key-form checks.
#[test]
fn a_device_bundle_forged_at_the_signed_prekey_signature_stops_after_two_signature_checks() {
    let peer = Peer::of(SEED_V1, 1);
    let (public, _private) = peer.static_prekeys();
    let mut wire = peer.sign(&public);
    wire.signed_prekey.signature[0] ^= 1;
    wire.signature = *peer
        .device_key
        .sign(&wire.signed_message())
        .expect("signs")
        .as_bytes();
    let (result, counts) = counted(|| peer.verify(&wire));
    assert!(matches!(result, Err(DirectoryError::InvalidSignature)));
    assert_eq!(
        counts,
        WorkCounts {
            classical_signature_checks: 2,
            canonical_key_checks: 3,
            ..NO_WORK
        }
    );
}

#[test]
fn a_prekey_batch_check_costs_one_signature_check_and_hashes_the_encoded_batch() {
    let peer = Peer::of(SEED_V1, 1);
    let (one_time, _private) = generate_one_time_prekeys(2, &|_| false).expect("one-time");
    let account_id = *peer.keys.account_id();
    let batch = sign_prekey_batch(
        &peer.device_key,
        NODE_PEER_ID,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: peer.device_id,
            sequence: 1,
            one_time_prekeys: one_time,
        },
    )
    .expect("batch");
    let encoded_len = batch.encode().expect("encodes").len();
    let (result, counts) =
        counted(|| VerifiedPrekeyBatch::verify_signature(&batch, NODE_PEER_ID, &peer.contact));
    assert!(result.is_ok());
    assert_eq!(
        counts,
        WorkCounts {
            classical_signature_checks: 1,
            hashed_bytes: encoded_len,
            ..NO_WORK
        }
    );
}

fn temporary_bundle() -> VerifiedLinkingBundle {
    let identity = TemporaryIdentity::generate(clock().as_ref()).expect("temporary identity");
    sign_linking_bundle(&identity, LINKING_CREATED_AT_MS).expect("signed bundle")
}

/// The counts of `check_keys` then `verify` of `bytes`, and whether it passed.
fn linking_check(bytes: &[u8]) -> (bool, WorkCounts) {
    counted(|| {
        LinkingBundle::parse(bytes)
            .and_then(VerifiedLinkingBundle::verify)
            .is_ok()
    })
}

const LINKING_KEY_FORMS: WorkCounts = WorkCounts {
    // Identity, device and signed prekey; then the temporary id of the identity.
    canonical_key_checks: 3,
    hashed_bytes: TEMPORARY_ID_PREFIX.len() + CURVE_KEY_LEN,
    ..NO_WORK
};

#[test]
fn a_valid_linking_bundle_costs_three_signature_checks() {
    let bundle = temporary_bundle();
    assert_eq!(
        linking_check(bundle.as_bytes()),
        (
            true,
            WorkCounts {
                classical_signature_checks: 3,
                ..LINKING_KEY_FORMS
            }
        )
    );
}

#[test]
fn a_linking_bundle_forged_at_the_bundle_signature_stops_after_one_check() {
    let mut bytes = *temporary_bundle().as_bytes();
    bytes[LINKING_BUNDLE_SIGNATURE_AT] ^= 1;
    assert_eq!(
        linking_check(&bytes),
        (
            false,
            WorkCounts {
                classical_signature_checks: 1,
                ..LINKING_KEY_FORMS
            }
        )
    );
}

/// The bundle signature covers the prekey signatures, so a bundle forged at
/// the signed-prekey signature fails the first of the three checks. A bundle
/// that passes the first check and fails the second needs the temporary
/// identity's private key, which no public function signs with.
#[test]
fn a_linking_bundle_forged_at_the_signed_prekey_signature_fails_at_the_first_check() {
    let mut bytes = *temporary_bundle().as_bytes();
    bytes[LINKING_SIGNED_PREKEY_SIGNATURE_AT] ^= 1;
    assert_eq!(
        linking_check(&bytes),
        (
            false,
            WorkCounts {
                classical_signature_checks: 1,
                ..LINKING_KEY_FORMS
            }
        )
    );
}

#[test]
fn an_identity_key_form_check_counts_one_canonical_key_check() {
    let key = support::identity_of(SEED_V1)
        .public_key()
        .expect("public key")
        .serialize();
    let result = counted(|| IdentityPublicKey::from_serialized(&key).is_ok());
    assert_eq!(result, (true, ONE_KEY_CHECK));
}

#[test]
fn a_device_key_form_check_counts_one_canonical_key_check() {
    let key = DeviceAuthKey::generate_for_tests()
        .expect("random")
        .public_key()
        .expect("public key")
        .serialize();
    let result = counted(|| DeviceAuthPublicKey::from_serialized(&key).is_ok());
    assert_eq!(result, (true, ONE_KEY_CHECK));
}

#[test]
fn a_mailbox_key_form_check_counts_one_canonical_key_check() {
    let key = MailboxKey::generate_for_tests()
        .expect("mailbox key")
        .public_key()
        .expect("public key")
        .serialize();
    let result = counted(|| MailboxPublicKey::from_serialized(&key).is_ok());
    assert_eq!(result, (true, ONE_KEY_CHECK));
}

#[test]
fn a_write_key_form_check_counts_one_canonical_key_check() {
    let key = MailboxWriteKey::generate_for_tests()
        .expect("write key")
        .public_key()
        .expect("public key")
        .serialize();
    let result = counted(|| MailboxWritePublicKey::from_serialized(&key).is_ok());
    assert_eq!(result, (true, ONE_KEY_CHECK));
}

#[test]
fn a_key_of_the_wrong_length_or_type_is_refused_before_the_key_check() {
    let mut valid = support::identity_of(SEED_V1)
        .public_key()
        .expect("public key")
        .serialize();
    let (short, counts) = counted(|| IdentityPublicKey::from_serialized(&valid[..32]).is_err());
    assert_eq!((short, counts), (true, NO_WORK));
    valid[0] = 0x06;
    let (wrong_type, counts) = counted(|| IdentityPublicKey::from_serialized(&valid).is_err());
    assert_eq!((wrong_type, counts), (true, NO_WORK));
}

#[test]
fn a_key_that_is_not_canonical_still_costs_one_key_check() {
    let mut not_canonical = [0xff_u8; CURVE_KEY_LEN];
    not_canonical[0] = 0x05;
    let (refused, counts) = counted(|| IdentityPublicKey::from_serialized(&not_canonical).is_err());
    assert_eq!((refused, counts), (true, ONE_KEY_CHECK));
}

#[test]
fn a_blob_digest_hashes_exactly_the_blob() {
    for length in [0, 1, 64, 65_536] {
        let blob = vec![0x5a; length];
        assert_eq!(
            counted(|| BlobDigest::of(&blob)).1,
            hashed(length),
            "{length}"
        );
    }
}

#[test]
fn each_identifier_hashes_its_prefix_and_its_input() {
    let seed = Seed::from_provisioning(SEED_V1).expect("canonical test seed");
    let identity = seed
        .identity()
        .and_then(|private| private.public_key())
        .expect("public key");
    let identity_pq = seed
        .identity_pq()
        .and_then(|private| private.public_key())
        .expect("pq public key");
    assert_eq!(
        PQ_KEY_HASH_PREFIX.len() + KIND_BYTE_LEN + PQ_PUBLIC_KEY_LEN,
        2623
    );
    assert_eq!(
        counted(|| IdentityPqKeyHash::of(&identity_pq)).1,
        hashed(PQ_KEY_HASH_PREFIX.len() + KIND_BYTE_LEN + PQ_PUBLIC_KEY_LEN)
    );
    let pq_key_hash = IdentityPqKeyHash::of(&identity_pq);
    assert_eq!(
        ACCOUNT_ID_PREFIX.len() + CURVE_KEY_LEN + KIND_BYTE_LEN + PQ_KEY_HASH_LEN,
        86
    );
    assert_eq!(
        counted(|| AccountId::of(&identity, &pq_key_hash)).1,
        hashed(ACCOUNT_ID_PREFIX.len() + CURVE_KEY_LEN + KIND_BYTE_LEN + PQ_KEY_HASH_LEN)
    );
    assert_eq!(
        counted(|| LinkingTemporaryId::of(&identity)).1,
        hashed(TEMPORARY_ID_PREFIX.len() + CURVE_KEY_LEN)
    );
    let mailbox = MailboxKey::generate_for_tests().expect("mailbox key");
    let mailbox = mailbox.public_key().expect("public key");
    assert_eq!(
        counted(|| mailbox.mailbox_id()).1,
        hashed(MAILBOX_ID_PREFIX.len() + CURVE_KEY_LEN)
    );
    assert_eq!(
        counted(|| intro_queue_key(&[7; 32], 1)).1,
        hashed(INTRO_QUEUE_KEY_PREFIX.len() + 32 + 1)
    );
    let bundle = temporary_bundle();
    assert_eq!(
        counted(|| bundle.fingerprint()).1,
        hashed(LINKING_FINGERPRINT_PREFIX.len() + bundle.as_bytes().len())
    );
    let device = DeviceAuthKey::generate_for_tests()
        .expect("device key")
        .public_key()
        .expect("public half");
    assert_eq!(
        counted(|| DeviceFingerprint::of(&device)).1,
        hashed(DEVICE_FINGERPRINT_PREFIX.len() + CURVE_KEY_LEN)
    );
}

/// ADR 0001 section 2.10 rule 1: a device key encoding that fails the
/// canonical check never reaches the fingerprint hash. The second encoding of
/// a point costs one key check and no hashed byte; a wrong length or type byte
/// is refused before the key check too.
#[test]
fn a_refused_device_key_encoding_hashes_nothing_for_its_fingerprint() {
    let canonical = DeviceAuthKey::generate_for_tests()
        .expect("device key")
        .public_key()
        .expect("public half")
        .serialize();
    let mut second_encoding = canonical;
    second_encoding[32] |= 0x80;
    let fingerprint_of = |bytes: &[u8]| {
        DeviceAuthPublicKey::from_serialized(bytes)
            .map(|key| DeviceFingerprint::of(&key))
            .is_err()
    };
    assert_eq!(
        counted(|| fingerprint_of(&second_encoding)),
        (true, ONE_KEY_CHECK)
    );
    assert_eq!(
        counted(|| fingerprint_of(&canonical[..32])),
        (true, NO_WORK)
    );
    let mut wrong_type = canonical;
    wrong_type[0] = 0x06;
    assert_eq!(counted(|| fingerprint_of(&wrong_type)), (true, NO_WORK));
}

#[test]
fn finding_the_held_session_of_a_device_hashes_its_device_address() {
    let peer = Peer::of(SEED_V1, 1).peer();
    let (found, counts) = counted(|| {
        Vec::<Session>::new()
            .held_session(&peer)
            .map(|held| held.is_none())
    });
    assert_eq!(
        (found, counts),
        (
            Ok(true),
            hashed(DEVICE_ADDRESS_PREFIX.len() + CURVE_KEY_LEN)
        )
    );
}

#[test]
fn an_image_reference_and_its_check_each_hash_the_original() {
    let original = vec![0x42; 300];
    let (reference, counts) = counted(|| image_reference(ImageFormat::Webp, 8, 8, &original));
    assert_eq!(counts, hashed(300));
    let reference = reference.expect("reference");
    assert_eq!(
        counted(|| original_matches(&reference, &original)),
        (true, hashed(300))
    );
    // A length mismatch is refused before the hash.
    assert_eq!(
        counted(|| original_matches(&reference, &original[1..])),
        (false, NO_WORK)
    );
}

/// The bytes one safety number hashes (ADR 0001 section 2.11), written out: per side the first
/// SHA-512 round hashes 2 (version prefix) + 33 (key) + 32 (account id) + 33 (key) = 100 bytes
/// and each of the 5199 later rounds hashes 64 (previous digest) + 33 (key) = 97 bytes. 5200 is
/// the iteration count of the ADR. The two `AccountId` values come with the `AccountKeys` of each
/// side and are not hashed again.
const SAFETY_NUMBER_HASHED_BYTES: usize = 2 * (100 + 5199 * 97);

#[test]
fn a_safety_number_hashes_both_fingerprint_loops_and_no_account_id() {
    let local = pigeon_crypto::mothers::account_keys_a().unwrap();
    let remote = pigeon_crypto::mothers::account_keys_b().unwrap();
    assert_eq!(SAFETY_NUMBER_HASHED_BYTES, 1_008_806);
    let (number, counts) = counted(|| SafetyNumber::between(&local, &remote));
    assert!(number.is_ok());
    assert_eq!(counts, hashed(SAFETY_NUMBER_HASHED_BYTES));
}

/// ADR 0001 section 2.11: the safety number takes the `AccountKeys` of each side and nothing
/// else, so a key encoding reaches it only after the canonical check of the verifier or the seed
/// derivation that made those keys; no function takes key bytes or an identifier.
const _: fn(
    &pigeon_crypto::identity_records::AccountKeys,
    &pigeon_crypto::identity_records::AccountKeys,
) -> Result<SafetyNumber, pigeon_crypto::error::CryptoError> = SafetyNumber::between;
