// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed `pnet` key file of a private network (ADR 0031 sections 5.2 and
//! 5.8): the whole file against the `node:crypto` oracle
//! (`tests/vectors/node_key_file_oracle.mjs`), every refusal of
//! `open_network_key` before and after the AEAD, and the one use of the key.
//!
//! The refusals that must come before the AEAD are asked under a wrong operator
//! key: an opener that decrypted first would answer with the tag failure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::node_keys::{
    NetworkKey, NodeInstance, NodeKeyFileError, OperatorKey, SealedNodeFile, open_network_key,
    seal_network_key_for_tests,
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::locked_memory::LockedBytes;
use pigeon_proto::identity_records::NetworkId;

use crate::node_keys::{
    FIXED_LEN, KIND_IDENTITY, KIND_PNET, R, READ_LIMIT, charter, file_with_header, identity_file,
    node_secret_file, open_as_identity, operator_key, planted, private, refusal, row, with_header,
    wrong_operator_key,
};
use crate::support::{from_hex, hex};
use crate::vector_files::PNET_KEY_FILE;

/// The public test operator key of `pnet_key_file.txt`.
const OPERATOR_KEY: [u8; 32] = *b"pigeon-test-operator-key-public!";
/// The public test `pnet` key of `pnet_key_file.txt`.
const PNET_KEY: [u8; 32] = *b"pigeon-test-pnet-key-not-secret!";
/// The network id of `pnet_key_file.txt`.
const NETWORK_ID: &[u8] = b"private";
/// Another network id of the same length.
const OTHER_NETWORK_ID: &[u8] = b"privatf";

fn network(id: &[u8]) -> NetworkId {
    NetworkId::new(id.to_vec()).expect("1 to 255 bytes")
}

/// The sealed file of [`PNET_KEY`] for `network_id`.
fn pnet_file(key: &OperatorKey, network_id: &[u8]) -> Vec<u8> {
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&PNET_KEY);
    seal_network_key_for_tests(&charter(), key, &network(network_id), block)
        .expect("a pnet key is sealed")
        .as_bytes()
        .to_vec()
}

fn open(key: &OperatorKey, network_id: &[u8], file: &[u8]) -> Result<NetworkKey, NodeKeyFileError> {
    open_network_key(&charter(), key, &network(network_id), file)
}

/// The refusal of `file` in the slot of [`NETWORK_ID`] under a wrong operator
/// key, so any answer but the tag failure came before the AEAD.
fn refusal_before_the_aead(file: &[u8]) -> NodeKeyFileError {
    refusal(open(&wrong_operator_key(), NETWORK_ID, file))
}

/// ADR 0031 sections 5.2 and 6.1: the file sealed under the planted `R` is the
/// oracle's, byte for byte, and `63 + 7` bytes long.
#[test]
fn the_sealed_file_matches_the_node_crypto_oracle() {
    let key = operator_key(OPERATOR_KEY);
    let file = planted(R, || pnet_file(&key, NETWORK_ID));
    assert_eq!(hex(&file), row(PNET_KEY_FILE, "pnet-private"));
    assert_eq!(file.len(), 70);
}

/// The vector file holds the inputs the tests use and the locator that names
/// the file, so the two cannot drift.
#[test]
fn the_vector_inputs_are_the_test_inputs() {
    assert_eq!(from_hex(row(PNET_KEY_FILE, "operator-key")), OPERATOR_KEY);
    assert_eq!(from_hex(row(PNET_KEY_FILE, "pnet-key")), PNET_KEY);
    assert_eq!(from_hex(row(PNET_KEY_FILE, "network-id")), NETWORK_ID);
    assert_eq!(private(NETWORK_ID).locator(), row(PNET_KEY_FILE, "locator"));
}

/// The key is consumed once by a closure that gets the 32 opened bytes of the
/// vector file, and the closure's value is returned.
#[test]
fn the_network_key_closure_gets_the_opened_bytes_and_returns_its_value() {
    let file = from_hex(row(PNET_KEY_FILE, "pnet-private"));
    let network_key =
        open(&operator_key(OPERATOR_KEY), NETWORK_ID, &file).expect("the vector file opens");
    let (bytes, marker) = network_key.with_pnet_key_bytes(|bytes| (*bytes, 7_u8));
    assert_eq!(bytes, PNET_KEY);
    assert_eq!(marker, 7);
}

/// The shortest and the longest network id: `63 + n` bytes, and the file opens
/// in its own slot.
#[test]
fn a_pnet_file_of_a_1_and_a_255_byte_network_id_opens_in_its_slot() {
    let key = operator_key(OPERATOR_KEY);
    for network_id in [vec![7_u8], vec![9_u8; 255]] {
        let file = pnet_file(&key, &network_id);
        let n = network_id.len();
        assert_eq!(file.len(), FIXED_LEN + n);
        assert_eq!(file[..3], [0x01, KIND_PNET, u8::try_from(n).expect("n")]);
        assert_eq!(file[3..3 + n], network_id[..]);
        let opened = open(&key, &network_id, &file).expect("opens in its slot");
        assert_eq!(opened.with_pnet_key_bytes(|bytes| *bytes), PNET_KEY);
    }
}

#[test]
fn an_identity_file_is_a_kind_mismatch_before_the_aead() {
    let file = identity_file(&operator_key(OPERATOR_KEY), &private(NETWORK_ID));
    assert_eq!(
        refusal_before_the_aead(&file),
        NodeKeyFileError::KindMismatch
    );
}

#[test]
fn a_node_secret_file_is_a_kind_mismatch_before_the_aead() {
    let file = node_secret_file(&operator_key(OPERATOR_KEY), &private(NETWORK_ID));
    assert_eq!(
        refusal_before_the_aead(&file),
        NodeKeyFileError::KindMismatch
    );
}

/// Another id of the same length, a prefix of the id and a longer id.
#[test]
fn the_file_of_another_network_is_a_network_mismatch_before_the_aead() {
    let key = operator_key(OPERATOR_KEY);
    for other in [OTHER_NETWORK_ID, b"privat", b"private2"] {
        assert_eq!(
            refusal_before_the_aead(&pnet_file(&key, other)),
            NodeKeyFileError::NetworkMismatch,
            "{other:?}"
        );
    }
}

/// ADR 0031 section 5.2: kind `0x03` needs a network id of 1 to 255 bytes, so
/// a `pnet` file with `n = 0` is refused for its `n`; the files that the public
/// instance has are refused for their kind.
#[test]
fn a_public_file_is_refused_before_the_aead() {
    assert_eq!(
        refusal_before_the_aead(&file_with_header(0x01, KIND_PNET, &[])),
        NodeKeyFileError::NetworkIdNotAllowed
    );
    let key = operator_key(OPERATOR_KEY);
    for file in [
        node_secret_file(&key, &NodeInstance::Public),
        identity_file(&key, &NodeInstance::Public),
    ] {
        assert_eq!(
            refusal_before_the_aead(&file),
            NodeKeyFileError::KindMismatch
        );
    }
}

/// Empty, one byte short, one byte long and one byte over the read limit.
#[test]
fn a_file_of_a_wrong_length_is_refused_before_the_aead() {
    let file = pnet_file(&operator_key(OPERATOR_KEY), NETWORK_ID);
    let resized = |length: usize| {
        let mut bytes = file.clone();
        bytes.resize(length, 0);
        bytes
    };
    for (length, expected) in [
        (0, NodeKeyFileError::Truncated),
        (69, NodeKeyFileError::WrongLength),
        (71, NodeKeyFileError::WrongLength),
        (READ_LIMIT + 1, NodeKeyFileError::TooLong),
    ] {
        assert_eq!(
            refusal_before_the_aead(&resized(length)),
            expected,
            "{length} bytes"
        );
    }
}

/// ADR 0031 section 5.2: a header edited to match the slot passes every
/// structural check and still fails the tag, because the AAD is built from the
/// slot: each byte of the network id, its length, and the kind in both
/// directions. The label and the version are constants of the slot, and
/// `pigeon-crypto-primitives` changes every byte of the AAD.
#[test]
fn a_header_edited_to_match_the_slot_fails_the_tag() {
    let key = operator_key(OPERATOR_KEY);
    let file = pnet_file(&key, NETWORK_ID);
    let old_n = NETWORK_ID.len();
    for index in 0..old_n {
        let mut other = NETWORK_ID.to_vec();
        other[index] ^= 0x01;
        let edited = with_header(&file, old_n, KIND_PNET, &other);
        assert_eq!(
            refusal(open(&key, &other, &edited)),
            NodeKeyFileError::TagMismatch,
            "network id byte {index}"
        );
    }
    let shorter = &NETWORK_ID[..old_n - 1];
    assert_eq!(
        refusal(open(
            &key,
            shorter,
            &with_header(&file, old_n, KIND_PNET, shorter)
        )),
        NodeKeyFileError::TagMismatch,
        "a shorter network id"
    );
    let instance = private(NETWORK_ID);
    for (name, other_file) in [
        ("identity", identity_file(&key, &instance)),
        ("node secret", node_secret_file(&key, &instance)),
    ] {
        let edited = with_header(&other_file, old_n, KIND_PNET, NETWORK_ID);
        assert_eq!(
            refusal(open(&key, NETWORK_ID, &edited)),
            NodeKeyFileError::TagMismatch,
            "{name} to pnet"
        );
    }
    let edited = with_header(&file, old_n, KIND_IDENTITY, NETWORK_ID);
    assert_eq!(
        open_as_identity(&key, &instance, &edited),
        NodeKeyFileError::TagMismatch,
        "pnet to identity"
    );
}

#[test]
fn every_changed_byte_of_nonce_ciphertext_and_tag_fails_the_tag() {
    let key = operator_key(OPERATOR_KEY);
    let file = pnet_file(&key, NETWORK_ID);
    for index in 3 + NETWORK_ID.len()..file.len() {
        let mut changed = file.clone();
        changed[index] ^= 0x01;
        assert_eq!(
            refusal(open(&key, NETWORK_ID, &changed)),
            NodeKeyFileError::TagMismatch,
            "byte {index}"
        );
    }
}

#[test]
fn another_operator_key_fails_the_tag() {
    let file = pnet_file(&operator_key(OPERATOR_KEY), NETWORK_ID);
    assert_eq!(
        refusal(open(&wrong_operator_key(), NETWORK_ID, &file)),
        NodeKeyFileError::TagMismatch
    );
}

/// The agreed signatures: the charter first, a [`NetworkId`] and never a
/// [`NodeInstance`], so a public slot cannot be written.
#[test]
fn the_network_key_functions_have_their_agreed_signatures() {
    let _: fn(
        &NodeCharter,
        &OperatorKey,
        &NetworkId,
        &[u8],
    ) -> Result<NetworkKey, NodeKeyFileError> = open_network_key;
    let _: fn(
        &NodeCharter,
        &OperatorKey,
        &NetworkId,
        LockedBytes<32>,
    ) -> Result<SealedNodeFile, NodeKeyFileError> = seal_network_key_for_tests;
}
