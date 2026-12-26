// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0021 sections 2.4, 2.5, 2.7: the signature of every public
//! function of the mailbox proofs (the two confirms of section 2.8 included), the write grant and the secret payload
//! is pinned here, next to the list `public_items.txt` that `public_inventory.rs`
//! compares with the source. A change of a parameter or a return type fails the
//! coercion, not only the list.
#![allow(
    clippy::type_complexity,
    reason = "each binding spells a full signature on purpose; aliases would hide it"
)]

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, SIGNATURE_LEN};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::intro_confirm_proof::IntroConfirmProof;
use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest};
use pigeon_crypto::mailbox_key::{
    MAILBOX_SIGNATURE_LEN, MailboxKey, MailboxPublicKey, MailboxSignature,
};
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mailbox_read_proof::MailboxReadProof;
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_crypto::mailbox_write_proof::{
    BLOB_DIGEST_LEN, BlobDigest, MailboxWriteProof, PutSigner, WRITE_PROOF_FIELDS_LEN,
    WRITE_PROOF_STORED_LEN,
};
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::secret_payload::{SecretPayload, SecretPayloadError};
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::{BindingError, PendingBinding};
use pigeon_crypto::write_grant::{
    GrantNode, MAX_GRANT_NODE_LEN, MAX_WRITE_GRANT_LEN, ReceivedWriteGrant, WRITE_GRANT_VERSION,
    WriteGrant, WriteGrantError,
};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{
    IntroBlobNames, IntroQueueKey, MAILBOX_PUT_DOMAIN, MailboxBlobDigest, MailboxBlobDigests,
};

#[test]
fn the_write_proof_functions_have_the_documented_signatures() {
    let _: fn(&[u8]) -> BlobDigest = BlobDigest::of;
    let _: fn(&[u8]) -> Result<BlobDigest, MailboxProofError> = BlobDigest::from_bytes;
    let _: for<'a> fn(&'a BlobDigest) -> &'a [u8; BLOB_DIGEST_LEN] = BlobDigest::as_bytes;
    let _: fn(
        &MailboxWriteKey,
        &MailboxId,
        u64,
        &[u8],
    ) -> Result<MailboxWriteProof, MailboxProofError> = MailboxWriteProof::sign;
    let _: fn(
        &ReceivedWriteKey,
        &MailboxId,
        u64,
        &[u8],
    ) -> Result<MailboxWriteProof, MailboxProofError> = MailboxWriteProof::sign;
    let _ = |signer: &dyn PutSigner, mailbox: &MailboxId| {
        MailboxWriteProof::sign(signer, mailbox, 0, b"blob")
    };
    let _: fn(u64, &[u8]) -> Result<MailboxWriteProof, MailboxProofError> =
        MailboxWriteProof::from_parts;
    let _: fn(&[u8]) -> Result<MailboxWriteProof, MailboxProofError> =
        MailboxWriteProof::from_stored_bytes;
    let _: fn(
        &MailboxWriteProof,
        &MailboxWritePublicKey,
        &MailboxId,
        &BlobDigest,
    ) -> Result<(), MailboxProofError> = MailboxWriteProof::verify;
    let _: fn(&MailboxId, u64, &BlobDigest) -> [u8; WRITE_PROOF_FIELDS_LEN] =
        MailboxWriteProof::signed_fields;
    let _: fn(&MailboxWriteProof) -> [u8; WRITE_PROOF_STORED_LEN] =
        MailboxWriteProof::to_stored_bytes;
    let _: fn(&MailboxWriteProof) -> u64 = MailboxWriteProof::timestamp_ms;
    let _: for<'a> fn(&'a MailboxWriteProof) -> &'a MailboxSignature = MailboxWriteProof::signature;
    assert_eq!(BLOB_DIGEST_LEN, 32);
    assert_eq!(
        MAILBOX_PUT_DOMAIN.as_bytes().len() + WRITE_PROOF_FIELDS_LEN,
        93
    );
    assert_eq!(WRITE_PROOF_STORED_LEN, 72);
}

#[test]
fn the_read_proof_functions_have_the_documented_signatures() {
    let _: fn(&MailboxKey, &[u8], &ChallengeNonce) -> Result<MailboxReadProof, MailboxProofError> =
        MailboxReadProof::sign;
    let _: fn(&[u8]) -> Result<MailboxReadProof, MailboxProofError> = MailboxReadProof::from_bytes;
    let _: fn(
        &MailboxReadProof,
        &MailboxPublicKey,
        &[u8],
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = MailboxReadProof::verify;
    let _: fn(&[u8], &MailboxId, &ChallengeNonce) -> Result<Vec<u8>, MailboxProofError> =
        MailboxReadProof::signed_fields;
    let _: for<'a> fn(&'a MailboxReadProof) -> &'a [u8; MAILBOX_SIGNATURE_LEN] =
        MailboxReadProof::as_bytes;
}

#[test]
fn the_intro_read_proof_functions_have_the_documented_signatures() {
    let _: fn(
        &DeviceAuthKey,
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> = IntroReadProof::sign;
    let _: fn(&[u8]) -> Result<IntroReadProof, MailboxProofError> = IntroReadProof::from_bytes;
    let _: fn(
        &IntroReadProof,
        &DeviceAuthPublicKey,
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = IntroReadProof::verify;
    let _: fn(
        &IntroReadProof,
        &DeviceAuthPublicKey,
        &[u8],
        &[u8],
        DeviceId,
        &ChallengeNonce,
    ) -> Result<(), MailboxProofError> = IntroReadProof::verify_for_account_bytes;
    let _: fn(&[u8], &AccountId, DeviceId, &ChallengeNonce) -> Result<Vec<u8>, MailboxProofError> =
        IntroReadProof::signed_fields;
    let _: for<'a> fn(&'a IntroReadProof) -> &'a [u8; SIGNATURE_LEN] = IntroReadProof::as_bytes;
}

/// ADR 0021 sections 2.7, 2.8 and 2.10: the confirm signers take the one key
/// whose domain they sign, the mailbox key and the device key, never a raw
/// message.
#[test]
fn the_mailbox_confirm_proof_functions_have_the_documented_signatures() {
    let _: fn(
        &MailboxKey,
        u64,
        &MailboxBlobDigests,
    ) -> Result<MailboxConfirmProof, MailboxProofError> = MailboxConfirmProof::sign;
    let _: fn(&[u8]) -> Result<MailboxConfirmProof, MailboxProofError> =
        MailboxConfirmProof::from_bytes;
    let _: fn(
        &MailboxConfirmProof,
        &MailboxPublicKey,
        u64,
        &MailboxBlobDigests,
    ) -> Result<(), MailboxProofError> = MailboxConfirmProof::verify;
    let _: fn(&MailboxId, u64, &MailboxBlobDigests) -> Vec<u8> = MailboxConfirmProof::signed_fields;
    let _: for<'a> fn(&'a MailboxConfirmProof) -> &'a [u8; MAILBOX_SIGNATURE_LEN] =
        MailboxConfirmProof::as_bytes;
    let _: fn(&BlobDigest) -> MailboxBlobDigest = confirm_digest;
}

#[test]
fn the_intro_confirm_proof_functions_have_the_documented_signatures() {
    let _: fn(
        &DeviceAuthKey,
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
        &IntroBlobNames,
    ) -> Result<IntroConfirmProof, MailboxProofError> = IntroConfirmProof::sign;
    let _: fn(&[u8]) -> Result<IntroConfirmProof, MailboxProofError> =
        IntroConfirmProof::from_bytes;
    let _: fn(
        &IntroConfirmProof,
        &DeviceAuthPublicKey,
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
        &IntroBlobNames,
    ) -> Result<(), MailboxProofError> = IntroConfirmProof::verify;
    let _: fn(
        &[u8],
        &AccountId,
        DeviceId,
        &ChallengeNonce,
        &IntroBlobNames,
    ) -> Result<Vec<u8>, MailboxProofError> = IntroConfirmProof::signed_fields;
    let _: for<'a> fn(&'a IntroConfirmProof) -> &'a [u8; SIGNATURE_LEN] =
        IntroConfirmProof::as_bytes;
}

#[test]
fn the_secret_payload_functions_have_the_documented_signatures() {
    let _: fn(usize) -> Result<SecretPayload, SecretPayloadError> = SecretPayload::with_capacity;
    let _: fn(&mut SecretPayload, &[u8]) -> Result<(), SecretPayloadError> =
        SecretPayload::extend_from_slice;
    let _: fn(&mut SecretPayload, usize) -> Result<(), SecretPayloadError> =
        SecretPayload::pad_with_zeros_to;
    let _: fn(&SecretPayload) -> usize = SecretPayload::len;
    let _: fn(&SecretPayload) -> bool = SecretPayload::is_empty;
    let _: fn(&SecretPayload) -> usize = SecretPayload::capacity;
    // The two exits both encrypt.
    let _: fn(&SecretPayload, &mut Session) -> Result<Vec<u8>, CryptoError> =
        SecretPayload::encrypt;
    let _: for<'a> fn(&SecretPayload, PendingBinding<'a>) -> Result<Vec<u8>, BindingError> =
        SecretPayload::seal_first_message;
}

#[test]
fn the_write_grant_functions_have_the_documented_signatures() {
    let _: fn(NetworkId, MailboxId, &MailboxWriteKey, u64, GrantNode) -> WriteGrant =
        WriteGrant::new;
    let _: fn(&WriteGrant) -> usize = WriteGrant::encoded_len;
    // The one export: into a payload that only a session can encrypt.
    let _: fn(&WriteGrant, &mut SecretPayload) -> Result<(), SecretPayloadError> =
        WriteGrant::append_to;
    // The readers yield the received type.
    let _: fn(&[u8]) -> Result<(ReceivedWriteGrant, usize), WriteGrantError> =
        WriteGrant::parse_prefix;
    let _: fn(&[u8]) -> Result<ReceivedWriteGrant, WriteGrantError> = WriteGrant::parse;
    let _: for<'a> fn(&'a WriteGrant) -> &'a NetworkId = WriteGrant::network_id;
    let _: for<'a> fn(&'a WriteGrant) -> &'a MailboxId = WriteGrant::mailbox_id;
    let _: fn(&WriteGrant) -> u64 = WriteGrant::registration_version;
    let _: for<'a> fn(&'a WriteGrant) -> &'a GrantNode = WriteGrant::node;
    // The received grant: built from typed parts, never raw bytes; it takes the
    // key itself, so building it makes no second copy.
    let _: fn(NetworkId, MailboxId, ReceivedWriteKey, u64, GrantNode) -> ReceivedWriteGrant =
        ReceivedWriteGrant::new;
    let _: fn(&[u8]) -> Result<GrantNode, WriteGrantError> = GrantNode::new;
    let _: for<'a> fn(&'a GrantNode) -> &'a [u8] = GrantNode::as_bytes;
    let _: fn(&ReceivedWriteGrant) -> usize = ReceivedWriteGrant::encoded_len;
    let _: fn(&ReceivedWriteGrant, &mut SecretPayload) -> Result<(), SecretPayloadError> =
        ReceivedWriteGrant::append_to;
    let _: fn(&ReceivedWriteGrant, &MailboxRegistration) -> Result<(), WriteGrantError> =
        ReceivedWriteGrant::check_registration;
    let _: for<'a> fn(&'a ReceivedWriteGrant) -> &'a NetworkId = ReceivedWriteGrant::network_id;
    let _: for<'a> fn(&'a ReceivedWriteGrant) -> &'a MailboxId = ReceivedWriteGrant::mailbox_id;
    let _: fn(&ReceivedWriteGrant) -> u64 = ReceivedWriteGrant::registration_version;
    let _: for<'a> fn(&'a ReceivedWriteGrant) -> &'a GrantNode = ReceivedWriteGrant::node;
    let _: for<'a> fn(&'a ReceivedWriteGrant) -> &'a ReceivedWriteKey =
        ReceivedWriteGrant::write_key;
    assert_eq!(MAX_WRITE_GRANT_LEN, 585);
    assert_eq!(MAX_GRANT_NODE_LEN, 255);
    assert_eq!(WRITE_GRANT_VERSION, 1);
}

#[test]
fn the_intro_queue_key_function_has_the_documented_signature() {
    let _: fn(&[u8; ACCOUNT_ID_LEN], u8) -> IntroQueueKey = intro_queue_key;
}
