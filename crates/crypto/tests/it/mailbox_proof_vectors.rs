// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of ADR 0021 sections 2.4, 2.5 and 2.7
//! (`docs/adr/vectors/0021-mailbox-proofs-v1.json`), read by the
//! public API of `pigeon-crypto`. The file is made by a generator kept
//! outside the public tree (libsignal, seeded) and checked
//! there by `proofs_oracle.py`, which uses no libsignal and no `RustCrypto`: the
//! expected answers are not computed by the code under test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_key::MailboxPublicKey;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mailbox_read_proof::MailboxReadProof;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::session::Session;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{INTRO_READ_DOMAIN, MAILBOX_PUT_DOMAIN, MAILBOX_READ_DOMAIN};
use serde_json::Value;
use support::{Peer, SEED_V1, SEED_V2, from_hex};

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0021-mailbox-proofs-v1.json"
);

/// The negative cases the frozen file holds per kind. Exact on purpose: a case
/// added to the file without a test run, or dropped from it, fails here.
const WRITE_NEGATIVE_COUNT: usize = 11;
const READ_NEGATIVE_COUNT: usize = 12;
const INTRO_NEGATIVE_COUNT: usize = 12;
const GRANT_NEGATIVE_COUNT: usize = 22;

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

fn bytes(entry: &Value, name: &str) -> Vec<u8> {
    from_hex(entry[name].as_str().expect("hex field"))
}

fn text<'a>(entry: &'a Value, name: &str) -> &'a str {
    entry[name].as_str().expect("text field")
}

fn entries<'a>(file: &'a Value, name: &str) -> &'a Vec<Value> {
    file[name].as_array().expect("array")
}

fn array<const N: usize>(entry: &Value, name: &str) -> [u8; N] {
    bytes(entry, name).try_into().expect("fixed length")
}

fn blob(entry: &Value) -> Vec<u8> {
    let spec = &entry["blob"];
    if let Some(hex) = spec["hex"].as_str() {
        return from_hex(hex);
    }
    let fill = from_hex(spec["fill"].as_str().expect("fill"))[0];
    vec![fill; usize::try_from(spec["len"].as_u64().expect("len")).expect("fits")]
}

fn error_name(error: MailboxProofError) -> String {
    format!("{error:?}")
}

// ----------------------------------------------------------------------------- write proofs

fn write_parts(entry: &Value) -> (MailboxWritePublicKey, MailboxId, BlobDigest, Vec<u8>) {
    (
        MailboxWritePublicKey::from_serialized(&bytes(entry, "write_public_key")).expect("key"),
        MailboxId::new(array(entry, "mailbox_id")),
        BlobDigest::of(&blob(entry)),
        bytes(entry, "signature"),
    )
}

#[test]
fn every_write_proof_vector_has_the_oracle_bytes_and_verifies() {
    let file = vector_file();
    assert_eq!(
        text(&file["strings"], "write_domain").as_bytes(),
        b"pigeon.mailbox-put.v1"
    );
    for entry in entries(&file, "write_proofs") {
        let id = text(entry, "id");
        let (key, mailbox, digest, signature) = write_parts(entry);
        assert_eq!(
            digest.as_bytes().as_slice(),
            bytes(entry, "blob_digest"),
            "{id}"
        );
        let timestamp = entry["timestamp_ms"].as_u64().expect("timestamp");
        assert_eq!(
            [
                MAILBOX_PUT_DOMAIN.as_bytes(),
                &MailboxWriteProof::signed_fields(&mailbox, timestamp, &digest)
            ]
            .concat(),
            bytes(entry, "signed_bytes"),
            "{id}"
        );
        let proof = MailboxWriteProof::from_parts(timestamp, &signature).expect("64 bytes");
        assert_eq!(proof.verify(&key, &mailbox, &digest), Ok(()), "{id}");
        assert_eq!(
            proof.to_stored_bytes().as_slice(),
            bytes(entry, "stored"),
            "{id}"
        );
        assert_eq!(
            MailboxWriteProof::from_stored_bytes(&bytes(entry, "stored")),
            Ok(proof),
            "{id}"
        );
    }
}

#[test]
fn every_write_negative_vector_is_refused_with_the_oracle_error() {
    let file = vector_file();
    let negatives = entries(&file, "write_negatives");
    assert_eq!(
        negatives.len(),
        WRITE_NEGATIVE_COUNT,
        "the frozen negative cases are all run"
    );
    for entry in negatives {
        let id = text(entry, "id");
        let (key, mailbox, digest, signature) = write_parts(entry);
        let timestamp = entry["timestamp_ms"].as_u64().expect("timestamp");
        let answer = MailboxWriteProof::from_parts(timestamp, &signature)
            .and_then(|proof| proof.verify(&key, &mailbox, &digest))
            .map_or_else(error_name, |()| "accepted".to_owned());
        assert_eq!(answer, text(entry, "expect"), "{id}");
    }
}

// ----------------------------------------------------------------------------- read proofs

fn read_parts(entry: &Value) -> (MailboxPublicKey, Vec<u8>, ChallengeNonce) {
    (
        MailboxPublicKey::from_serialized(&bytes(entry, "mailbox_public_key")).expect("key"),
        bytes(entry, "node_peer_id"),
        ChallengeNonce::new(array(entry, "nonce")),
    )
}

#[test]
fn every_read_proof_vector_has_the_oracle_bytes_and_verifies() {
    let file = vector_file();
    assert_eq!(
        text(&file["strings"], "read_domain").as_bytes(),
        b"pigeon.mailbox-read.v1"
    );
    for entry in entries(&file, "read_proofs") {
        let id = text(entry, "id");
        let (key, peer, nonce) = read_parts(entry);
        assert_eq!(
            key.mailbox_id().as_bytes().as_slice(),
            bytes(entry, "mailbox_id"),
            "{id}"
        );
        assert_eq!(
            [
                MAILBOX_READ_DOMAIN.as_bytes(),
                &MailboxReadProof::signed_fields(&peer, &key.mailbox_id(), &nonce).expect("bytes")
            ]
            .concat(),
            bytes(entry, "signed_bytes"),
            "{id}"
        );
        let proof = MailboxReadProof::from_bytes(&bytes(entry, "signature")).expect("64 bytes");
        assert_eq!(proof.verify(&key, &peer, &nonce), Ok(()), "{id}");
    }
}

#[test]
fn every_read_negative_vector_is_refused_with_the_oracle_error() {
    let file = vector_file();
    let negatives = entries(&file, "read_negatives");
    assert_eq!(
        negatives.len(),
        READ_NEGATIVE_COUNT,
        "the frozen negative cases are all run"
    );
    for entry in negatives {
        let id = text(entry, "id");
        let (key, peer, nonce) = read_parts(entry);
        let answer = MailboxReadProof::from_bytes(&bytes(entry, "signature"))
            .and_then(|proof| proof.verify(&key, &peer, &nonce))
            .map_or_else(error_name, |()| "accepted".to_owned());
        assert_eq!(answer, text(entry, "expect"), "{id}");
    }
}

// ----------------------------------------------------------------------------- intro read proofs

struct IntroParts {
    key: DeviceAuthPublicKey,
    /// The `AccountId` v2 of the row's identity key and raw `pq_key_hash`
    /// input (spec section 3.13.7), built here and equal to the oracle's bytes.
    account: AccountId,
    device: DeviceId,
    peer: Vec<u8>,
    nonce: ChallengeNonce,
}

/// The v2 account of a row: its identity key with its raw `pq_key_hash` input.
/// The vector inputs are no verified keys, so the account is the one a claim
/// names (`ClaimedPqKeyHash::claimed_account`), the same 86-byte hash.
fn claimed_account_of(entry: &Value) -> AccountId {
    let identity =
        IdentityPublicKey::from_serialized(&bytes(entry, "identity_public_key")).expect("identity");
    ClaimedPqKeyHash::from_bytes(array(entry, "pq_key_hash")).claimed_account(&identity)
}

fn intro_parts(entry: &Value) -> IntroParts {
    let account = claimed_account_of(entry);
    assert_eq!(
        account.as_bytes().as_slice(),
        bytes(entry, "account_id"),
        "the account id is the oracle's AccountId v2 of the row's inputs"
    );
    IntroParts {
        key: DeviceAuthPublicKey::from_serialized(&bytes(entry, "device_public_key")).expect("key"),
        account,
        device: DeviceId::new(u8::try_from(entry["device_id"].as_u64().expect("id")).expect("u8"))
            .expect("device id"),
        peer: bytes(entry, "node_peer_id"),
        nonce: ChallengeNonce::new(array(entry, "nonce")),
    }
}

#[test]
fn every_intro_read_proof_vector_has_the_oracle_bytes_and_verifies() {
    let file = vector_file();
    assert_eq!(
        text(&file["strings"], "intro_read_domain").as_bytes(),
        b"pigeon.intro-read.v1"
    );
    for entry in entries(&file, "intro_proofs") {
        let id = text(entry, "id");
        let parts = intro_parts(entry);
        let fields =
            IntroReadProof::signed_fields(&parts.peer, &parts.account, parts.device, &parts.nonce)
                .expect("bytes");
        assert_eq!(
            [INTRO_READ_DOMAIN.as_bytes(), &fields].concat(),
            bytes(entry, "signed_bytes"),
            "{id}"
        );
        let proof = IntroReadProof::from_bytes(&bytes(entry, "signature")).expect("64 bytes");
        assert_eq!(
            proof.verify(
                &parts.key,
                &parts.peer,
                &parts.account,
                parts.device,
                &parts.nonce
            ),
            Ok(()),
            "{id}"
        );
        assert_eq!(
            proof.verify_for_account_bytes(
                &parts.key,
                &parts.peer,
                &bytes(entry, "account_id"),
                parts.device,
                &parts.nonce
            ),
            Ok(()),
            "{id}: the oracle account id bytes verify the same proof"
        );
    }
}

#[test]
fn every_intro_read_vector_is_refused_for_a_non_canonical_raw_account() {
    let file = vector_file();
    for entry in entries(&file, "intro_proofs") {
        let id = text(entry, "id");
        let parts = intro_parts(entry);
        let proof = IntroReadProof::from_bytes(&bytes(entry, "signature")).expect("64 bytes");
        let account = bytes(entry, "account_id");
        let mut trailing = account.clone();
        trailing.push(0);
        let mut leading = vec![0];
        leading.extend_from_slice(&account);
        for (name, raw) in [
            ("empty", Vec::new()),
            ("31 bytes", account[..31].to_vec()),
            ("trailing zero", trailing),
            ("leading zero", leading),
        ] {
            let answer = proof
                .verify_for_account_bytes(&parts.key, &parts.peer, &raw, parts.device, &parts.nonce)
                .map_or_else(error_name, |()| "accepted".to_owned());
            assert_eq!(answer, "InvalidSignature", "{id}: {name}");
        }
    }
}

#[test]
fn every_intro_read_negative_vector_is_refused_with_the_oracle_error() {
    let file = vector_file();
    let negatives = entries(&file, "intro_negatives");
    assert_eq!(
        negatives.len(),
        INTRO_NEGATIVE_COUNT,
        "the frozen negative cases are all run"
    );
    for entry in negatives {
        let id = text(entry, "id");
        let parts = intro_parts(entry);
        let answer = IntroReadProof::from_bytes(&bytes(entry, "signature"))
            .and_then(|proof| {
                proof.verify(
                    &parts.key,
                    &parts.peer,
                    &parts.account,
                    parts.device,
                    &parts.nonce,
                )
            })
            .map_or_else(error_name, |()| "accepted".to_owned());
        assert_eq!(answer, text(entry, "expect"), "{id}");
        let raw_answer = IntroReadProof::from_bytes(&bytes(entry, "signature"))
            .and_then(|proof| {
                proof.verify_for_account_bytes(
                    &parts.key,
                    &parts.peer,
                    &bytes(entry, "account_id"),
                    parts.device,
                    &parts.nonce,
                )
            })
            .map_or_else(error_name, |()| "accepted".to_owned());
        assert_eq!(raw_answer, text(entry, "expect"), "{id}: raw account bytes");
    }
}

/// The one temporary-id row: a proof signed over the linking temporary id of an
/// identity key (the account of a linking queue, checked over raw bytes) does
/// not verify for the v2 account of the same key, typed or raw.
#[test]
fn a_temporary_id_intro_proof_does_not_verify_for_the_v2_account_of_the_same_key() {
    let file = vector_file();
    let rows = entries(&file, "intro_temporary_id_proofs");
    assert_eq!(rows.len(), 1, "one temporary-id row");
    let entry = &rows[0];
    assert_eq!(text(entry, "account_kind"), "linking-temporary-id");
    let identity =
        IdentityPublicKey::from_serialized(&bytes(entry, "identity_public_key")).expect("identity");
    let temporary = bytes(entry, "account_id");
    assert_eq!(
        LinkingTemporaryId::of(&identity).as_bytes().as_slice(),
        temporary,
        "the row's id is the temporary id of its identity key"
    );
    let v2_account = claimed_account_of(entry);
    assert_eq!(
        v2_account.as_bytes().as_slice(),
        bytes(entry, "v2_account_id")
    );
    assert_ne!(v2_account.as_bytes().as_slice(), temporary);
    let key =
        DeviceAuthPublicKey::from_serialized(&bytes(entry, "device_public_key")).expect("key");
    let peer = bytes(entry, "node_peer_id");
    let device = DeviceId::new(u8::try_from(entry["device_id"].as_u64().expect("id")).expect("u8"))
        .expect("device id");
    let nonce = ChallengeNonce::new(array(entry, "nonce"));
    let proof = IntroReadProof::from_bytes(&bytes(entry, "signature")).expect("64 bytes");
    assert_eq!(
        proof.verify_for_account_bytes(&key, &peer, &temporary, device, &nonce),
        Ok(()),
        "the proof verifies for the temporary id"
    );
    assert_eq!(
        proof.verify(&key, &peer, &v2_account, device, &nonce),
        Err(MailboxProofError::InvalidSignature)
    );
    assert_eq!(
        proof.verify_for_account_bytes(&key, &peer, v2_account.as_bytes(), device, &nonce),
        Err(MailboxProofError::InvalidSignature)
    );
}

// ----------------------------------------------------------------------------- write grants

fn established() -> (Session, Session) {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let (mut at_alice, mut at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    let reply = at_bob.encrypt(b"hello back").expect("reply");
    at_alice.decrypt(&reply).expect("alice opens");
    (at_alice, at_bob)
}

#[test]
fn every_grant_vector_parses_to_the_oracle_fields_and_exports_the_same_record() {
    let file = vector_file();
    assert_eq!(file["lengths"]["grant_max"], 585);
    let (mut at_alice, mut at_bob) = established();
    for entry in entries(&file, "grants") {
        let id = text(entry, "id");
        let record = bytes(entry, "record");
        let grant = WriteGrant::parse(&record).expect("parses");
        assert_eq!(
            grant.network_id().as_bytes(),
            bytes(entry, "network_id"),
            "{id}"
        );
        assert_eq!(
            grant.mailbox_id().as_bytes().as_slice(),
            bytes(entry, "mailbox_id"),
            "{id}"
        );
        assert_eq!(
            grant.registration_version(),
            entry["registration_version"].as_u64().expect("version"),
            "{id}"
        );
        assert_eq!(grant.node().as_bytes(), bytes(entry, "node"), "{id}");
        assert_eq!(
            grant
                .write_key()
                .public_key()
                .expect("public")
                .serialize()
                .as_slice(),
            bytes(entry, "write_public_key"),
            "the private bytes in the record give the oracle's public key: {id}"
        );
        // The export writes the same record: encrypt it and read it back out.
        let mut payload = SecretPayload::with_capacity(record.len()).expect("payload");
        grant.append_to(&mut payload).expect("fits exactly");
        assert_eq!(payload.len(), record.len(), "{id}");
        let ciphertext = payload.encrypt(&mut at_alice).expect("encrypts");
        assert_eq!(
            &*at_bob.decrypt(&ciphertext).expect("decrypts"),
            record.as_slice(),
            "{id}"
        );
    }
}

#[test]
fn every_grant_negative_vector_is_refused_with_the_oracle_error() {
    let file = vector_file();
    let negatives = entries(&file, "grant_negatives");
    assert_eq!(
        negatives.len(),
        GRANT_NEGATIVE_COUNT,
        "the frozen negative cases are all run"
    );
    for entry in negatives {
        let id = text(entry, "id");
        let answer = WriteGrant::parse(&bytes(entry, "record"))
            .err()
            .map_or_else(|| "accepted".to_owned(), |error| format!("{error:?}"));
        assert_eq!(answer, text(entry, "expect"), "{id}");
    }
}
