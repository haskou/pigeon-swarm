// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed node key file (ADR 0031 sections 5.1, 5.2, 5.5 and 5.6 items 1
//! and 3): the whole file against the `node:crypto` oracle
//! (`tests/vectors/node_key_file_oracle.mjs`), the exact length `63 + n`, every
//! refusal of the opener in its order and before any AEAD work, the slot
//! mismatches under a wrong operator key, the AAD taken from the slot, every
//! changed byte of nonce, ciphertext and tag, and the operator key block.
//!
//! The refusals that must come before the AEAD are asked under a wrong operator
//! key: an opener that decrypted first would answer with the tag failure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::node_keys::{
    NodeHedgeKey, NodeIdentitySeed, NodeInstance, NodeKeyFileError, NodeSecret, OperatorKey,
    draw_operator_key, open_identity_seed, open_node_secret, seal_new_identity_seed,
    seal_new_node_secret,
};
use pigeon_crypto_primitives::random::hedge::with_planted_r;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::clock::FixedClock;
use pigeon_platform::key_files::SEALED_FILE_READ_CAP;
use pigeon_platform::locked_memory::LockedBytes;
use pigeon_proto::identity_records::NetworkId;

use crate::support::{from_hex, hex};
use crate::vector_files::NODE_KEY_FILE;

/// The `R` of the oracle: a0 a1 .. bf.
pub(crate) const R: [u8; 32] = counting(0xa0);
/// The operator key of the oracle: 40 41 .. 5f.
const OPERATOR_KEY: [u8; 32] = counting(0x40);
/// The process start time of the oracle.
const START_MILLIS: u64 = 1_792_800_000_123;
/// The network id of the oracle: 10 11 .. 1f.
const NETWORK_ID: [u8; 16] = counting(0x10);
/// Another network id of the same length.
const OTHER_NETWORK_ID: [u8; 16] = counting(0x11);
/// Kind byte of the identity seed file.
pub(crate) const KIND_IDENTITY: u8 = 0x01;
/// Kind byte of the node secret file.
const KIND_NODE_SECRET: u8 = 0x02;
/// Kind byte of the `pnet` key file.
pub(crate) const KIND_PNET: u8 = 0x03;
/// Kind byte reserved for the ML-DSA-87 node key.
const KIND_RESERVED: u8 = 0x04;
/// The fixed part of a file: version, kind, n, nonce, ciphertext and tag.
pub(crate) const FIXED_LEN: usize = 63;
/// The most bytes the opener reads: 63 + 255 + 1.
pub(crate) const READ_LIMIT: usize = 319;

/// Bytes `start, start + 1, ..`.
const fn counting<const N: usize>(start: u8) -> [u8; N] {
    let mut bytes = [0_u8; N];
    let mut index = 0;
    while index < N {
        #[allow(clippy::cast_possible_truncation)]
        let offset = index as u8;
        bytes[index] = start.wrapping_add(offset);
        index += 1;
    }
    bytes
}

/// A row of `node_key_file.txt`.
fn vector(key: &str) -> &'static str {
    row(NODE_KEY_FILE, key)
}

/// The value of the one row `key` of a vector file.
pub(crate) fn row(file: &'static str, key: &str) -> &'static str {
    let prefix = format!("{key} = ");
    let mut rows = file.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    value
}

pub(crate) fn charter() -> NodeCharter {
    NodeCharter::mint()
}

fn clock() -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_millis(START_MILLIS))
}

pub(crate) fn operator_key(bytes: [u8; 32]) -> OperatorKey {
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&bytes);
    OperatorKey::from_file_block(&charter(), block).expect("a non-zero operator key")
}

pub(crate) fn wrong_operator_key() -> OperatorKey {
    operator_key(counting(0x41))
}

pub(crate) fn private(network_id: &[u8]) -> NodeInstance {
    NodeInstance::Private(NetworkId::new(network_id.to_vec()).expect("1 to 255 bytes"))
}

/// Runs `body` with every hedged draw of this process using `r`.
pub(crate) fn planted<T>(r: [u8; 32], body: impl FnOnce() -> T) -> T {
    let mut body = Some(body);
    let mut result = None;
    with_planted_r(r, &mut || result = body.take().map(|run| run()));
    result.expect("the body ran once")
}

pub(crate) fn node_secret_file(key: &OperatorKey, instance: &NodeInstance) -> Vec<u8> {
    seal_new_node_secret(&charter(), key, instance, &clock())
        .expect("a node secret is sealed")
        .as_bytes()
        .to_vec()
}

fn node_secret(key: &OperatorKey, instance: &NodeInstance) -> NodeSecret {
    open_node_secret(&charter(), key, instance, &node_secret_file(key, instance))
        .expect("the node secret opens in its slot")
}

pub(crate) fn identity_file(key: &OperatorKey, instance: &NodeInstance) -> Vec<u8> {
    let secret = node_secret(key, instance);
    seal_new_identity_seed(&charter(), key, &secret, instance, &clock())
        .expect("an identity seed is sealed")
        .as_bytes()
        .to_vec()
}

/// The error of a refused open; an accepted open fails the test.
pub(crate) fn refusal<T>(result: Result<T, NodeKeyFileError>) -> NodeKeyFileError {
    result.err().expect("the file was accepted")
}

fn open_as_node_secret(
    key: &OperatorKey,
    instance: &NodeInstance,
    bytes: &[u8],
) -> NodeKeyFileError {
    refusal(open_node_secret(&charter(), key, instance, bytes))
}

pub(crate) fn open_as_identity(
    key: &OperatorKey,
    instance: &NodeInstance,
    bytes: &[u8],
) -> NodeKeyFileError {
    refusal(open_identity_seed(&charter(), key, instance, bytes))
}

/// A file of exactly `63 + n` bytes with the given header and zero body.
pub(crate) fn file_with_header(version: u8, kind: u8, network_id: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        version,
        kind,
        u8::try_from(network_id.len()).expect("short id"),
    ];
    bytes.extend_from_slice(network_id);
    bytes.resize(FIXED_LEN + network_id.len(), 0);
    bytes
}

/// ADR 0031 sections 5.2 and 6.2, ADR 0013 rows 37 to 40: the files that a
/// fresh process seals under the planted `R` and the fixed clock equal the
/// oracle's, byte for byte (layout, rows 37, 38, 39, 11 and 40, AES-256-GCM),
/// and the opened identity seed is the oracle's row 40 value. Every test runs
/// in its own process (`cargo nextest`), so the counters of rows 39 and 40
/// start at 0 here.
#[test]
fn whole_files_match_the_node_crypto_oracle() {
    let key = operator_key(OPERATOR_KEY);
    let instance = private(&NETWORK_ID);
    let clock = clock();
    let (public_file, private_file) = planted(R, || {
        let public = seal_new_node_secret(&charter(), &key, &NodeInstance::Public, &clock)
            .expect("sealed")
            .as_bytes()
            .to_vec();
        let private = seal_new_node_secret(&charter(), &key, &instance, &clock)
            .expect("sealed")
            .as_bytes()
            .to_vec();
        (public, private)
    });
    assert_eq!(hex(&public_file), vector("node-secret-public"));
    assert_eq!(hex(&private_file), vector("node-secret-private"));
    let secret = open_node_secret(&charter(), &key, &instance, &private_file).expect("opens");
    let identity = planted(R, || {
        seal_new_identity_seed(&charter(), &key, &secret, &instance, &clock)
            .expect("sealed")
            .as_bytes()
            .to_vec()
    });
    assert_eq!(hex(&identity), vector("identity-private"));
    let seed = open_identity_seed(&charter(), &key, &instance, &identity).expect("opens");
    let opened = seed.with_keypair_bytes(|bytes| hex(&bytes[..]));
    assert_eq!(opened, vector("identity-seed-private"));
}

/// ADR 0031 section 5.2: the locator of an instance is `public`, or the
/// lowercase hex SHA-256 of the network id (64 characters), as the oracle has it.
#[test]
fn the_instance_locator_matches_the_oracle() {
    assert_eq!(NodeInstance::Public.locator(), "public");
    let locator = private(&NETWORK_ID).locator();
    assert_eq!(locator, vector("locator-private"));
    assert_eq!(locator.len(), 64);
    assert!(
        locator
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(private(&OTHER_NETWORK_ID).locator(), locator);
}

/// ADR 0031 section 5.2: a file is `version 0x01 | kind | n | network id |
/// nonce | ciphertext | tag`, exactly `63 + n` bytes, for n = 0, 1 and 255,
/// and it opens in its own slot.
#[test]
fn a_sealed_file_is_exactly_63_plus_n_bytes_and_opens_in_its_slot() {
    let key = operator_key(OPERATOR_KEY);
    for network_id in [Vec::new(), vec![7_u8], vec![9_u8; 255]] {
        let instance = if network_id.is_empty() {
            NodeInstance::Public
        } else {
            private(&network_id)
        };
        let n = network_id.len();
        for (kind, file) in [
            (KIND_NODE_SECRET, node_secret_file(&key, &instance)),
            (KIND_IDENTITY, identity_file(&key, &instance)),
        ] {
            assert_eq!(file.len(), FIXED_LEN + n, "kind {kind}, n {n}");
            assert_eq!(file[..3], [0x01, kind, u8::try_from(n).expect("n")]);
            assert_eq!(file[3..3 + n], network_id[..]);
        }
        let secret_file = node_secret_file(&key, &instance);
        assert!(open_node_secret(&charter(), &key, &instance, &secret_file).is_ok());
        let seed_file = identity_file(&key, &instance);
        assert!(open_identity_seed(&charter(), &key, &instance, &seed_file).is_ok());
    }
}

#[test]
fn empty_input_is_refused() {
    let key = wrong_operator_key();
    assert_eq!(
        open_as_node_secret(&key, &NodeInstance::Public, &[]),
        NodeKeyFileError::Truncated
    );
    assert_eq!(
        open_as_identity(&key, &NodeInstance::Public, &[]),
        NodeKeyFileError::Truncated
    );
}

/// An input shorter than the header fields it names is refused, never read
/// past its end: one or two bytes, and a header whose `n` is longer than the
/// rest of the input.
#[test]
fn a_header_shorter_than_its_network_id_is_refused_without_a_panic() {
    let key = wrong_operator_key();
    let instance = private(&NETWORK_ID);
    let mut names_more = vec![0x01, KIND_NODE_SECRET, 16];
    names_more.extend_from_slice(&NETWORK_ID[..15]);
    for input in [vec![0x01], vec![0x01, KIND_NODE_SECRET], names_more] {
        assert_eq!(
            open_as_node_secret(&key, &instance, &input),
            NodeKeyFileError::Truncated,
            "{input:?}"
        );
    }
}

/// ADR 0031 section 5.2: the opener reads at most 319 bytes (63 plus the
/// longest network id, plus one so that a trailing byte is seen), the cap of
/// the platform reader: 319 bytes reach the length check, 320 are refused as
/// too long, and the refusal names 319.
#[test]
fn input_over_319_bytes_is_refused() {
    assert_eq!(READ_LIMIT, SEALED_FILE_READ_CAP);
    let key = operator_key(OPERATOR_KEY);
    let longest = [9_u8; 255];
    let instance = private(&longest);
    let mut file = node_secret_file(&key, &instance);
    assert_eq!(file.len(), READ_LIMIT - 1);
    file.push(0);
    assert_eq!(
        open_as_node_secret(&wrong_operator_key(), &instance, &file),
        NodeKeyFileError::WrongLength,
        "319 bytes"
    );
    file.push(0);
    let too_long = open_as_node_secret(&wrong_operator_key(), &instance, &file);
    assert_eq!(too_long, NodeKeyFileError::TooLong, "320 bytes");
    assert_eq!(
        too_long.to_string(),
        "the node key file is longer than 319 bytes"
    );
    assert_eq!(
        open_as_identity(&wrong_operator_key(), &instance, &file),
        NodeKeyFileError::TooLong,
        "320 bytes, identity slot"
    );
}

/// The version window is [1, 1] (ADR 0012 AG4).
#[test]
fn version_0_and_2_are_refused() {
    let key = wrong_operator_key();
    for version in [0x00, 0x02, 0xff] {
        let file = file_with_header(version, KIND_NODE_SECRET, &[]);
        assert_eq!(
            open_as_node_secret(&key, &NodeInstance::Public, &file),
            NodeKeyFileError::UnsupportedVersion,
            "version {version}"
        );
    }
}

#[test]
fn an_unknown_kind_is_refused() {
    let key = wrong_operator_key();
    for kind in [0x00, 0x05, 0xff] {
        let file = file_with_header(0x01, kind, &[]);
        assert_eq!(
            open_as_node_secret(&key, &NodeInstance::Public, &file),
            NodeKeyFileError::UnknownKind,
            "kind {kind}"
        );
        assert_eq!(
            open_as_identity(&key, &NodeInstance::Public, &file),
            NodeKeyFileError::UnknownKind,
            "kind {kind}"
        );
    }
}

/// Kind 0x04 is reserved for the ML-DSA-87 node key and refused as such,
/// before the slot comparison.
#[test]
fn the_reserved_kind_0x04_is_refused() {
    let key = wrong_operator_key();
    let file = file_with_header(0x01, KIND_RESERVED, &[]);
    assert_eq!(
        open_as_node_secret(&key, &NodeInstance::Public, &file),
        NodeKeyFileError::ReservedKind
    );
    assert_eq!(
        open_as_identity(&key, &NodeInstance::Public, &file),
        NodeKeyFileError::ReservedKind
    );
}

/// Kind 0x03 (the `pnet` key) is refused by the kind in the node secret and in
/// the identity slot, with n = 0 or n = 16; its own opener is in `network_key`.
#[test]
fn a_pnet_file_is_refused_in_both_slots() {
    let key = wrong_operator_key();
    for network_id in [&[][..], &NETWORK_ID[..]] {
        let instance = if network_id.is_empty() {
            NodeInstance::Public
        } else {
            private(network_id)
        };
        let file = file_with_header(0x01, KIND_PNET, network_id);
        assert_eq!(
            open_as_node_secret(&key, &instance, &file),
            NodeKeyFileError::KindMismatch
        );
        assert_eq!(
            open_as_identity(&key, &instance, &file),
            NodeKeyFileError::KindMismatch
        );
    }
}

#[test]
fn a_file_one_byte_short_is_refused() {
    let key = operator_key(OPERATOR_KEY);
    for instance in [NodeInstance::Public, private(&NETWORK_ID)] {
        let mut file = node_secret_file(&key, &instance);
        file.pop();
        assert_eq!(
            open_as_node_secret(&wrong_operator_key(), &instance, &file),
            NodeKeyFileError::WrongLength
        );
    }
}

#[test]
fn a_trailing_byte_is_refused() {
    let key = operator_key(OPERATOR_KEY);
    for instance in [NodeInstance::Public, private(&NETWORK_ID)] {
        let mut file = identity_file(&key, &instance);
        file.push(0);
        assert_eq!(
            open_as_identity(&wrong_operator_key(), &instance, &file),
            NodeKeyFileError::WrongLength
        );
    }
}

/// ADR 0031 section 5.2 and the order of the opener: each input breaks two
/// rules, and the earlier rule answers. Too long before short; short before
/// the version; the version before the kind; an unknown kind before the
/// reserved one before the slot kind; the slot kind before the network; the
/// network before the length.
#[test]
fn the_refusals_come_in_their_fixed_order() {
    let key = wrong_operator_key();
    let public = NodeInstance::Public;
    let instance = private(&NETWORK_ID);
    let mut too_long_and_bad_version = file_with_header(0x02, KIND_NODE_SECRET, &[9; 255]);
    too_long_and_bad_version.resize(READ_LIMIT + 1, 0);
    assert_eq!(
        open_as_node_secret(&key, &instance, &too_long_and_bad_version),
        NodeKeyFileError::TooLong,
        "too long, bad version"
    );
    assert_eq!(
        open_as_node_secret(&key, &instance, &[0x02, KIND_NODE_SECRET, 16, 0x10]),
        NodeKeyFileError::Truncated,
        "short, bad version"
    );
    assert_eq!(
        open_as_node_secret(&key, &public, &file_with_header(0x02, 0x09, &[])),
        NodeKeyFileError::UnsupportedVersion,
        "bad version, unknown kind"
    );
    assert_eq!(
        open_as_node_secret(
            &key,
            &instance,
            &file_with_header(0x01, 0x09, &OTHER_NETWORK_ID)
        ),
        NodeKeyFileError::UnknownKind,
        "unknown kind, other network"
    );
    assert_eq!(
        open_as_node_secret(
            &key,
            &instance,
            &file_with_header(0x01, KIND_RESERVED, &OTHER_NETWORK_ID)
        ),
        NodeKeyFileError::ReservedKind,
        "reserved kind, other network"
    );
    assert_eq!(
        open_as_node_secret(
            &key,
            &instance,
            &file_with_header(0x01, KIND_IDENTITY, &OTHER_NETWORK_ID)
        ),
        NodeKeyFileError::KindMismatch,
        "other kind, other network"
    );
    let mut other_network_wrong_length =
        file_with_header(0x01, KIND_NODE_SECRET, &OTHER_NETWORK_ID);
    other_network_wrong_length.push(0);
    assert_eq!(
        open_as_node_secret(&key, &instance, &other_network_wrong_length),
        NodeKeyFileError::NetworkMismatch,
        "other network, wrong length"
    );
}

/// ADR 0031 section 5.6 item 3: the node secret file in the identity slot is
/// refused by the kind, before any AEAD work (under a wrong operator key).
#[test]
fn a_node_secret_file_in_the_identity_slot_is_a_kind_mismatch() {
    let instance = private(&NETWORK_ID);
    let file = node_secret_file(&operator_key(OPERATOR_KEY), &instance);
    assert_eq!(
        open_as_identity(&wrong_operator_key(), &instance, &file),
        NodeKeyFileError::KindMismatch
    );
}

#[test]
fn an_identity_file_in_the_node_secret_slot_is_a_kind_mismatch() {
    let instance = private(&NETWORK_ID);
    let file = identity_file(&operator_key(OPERATOR_KEY), &instance);
    assert_eq!(
        open_as_node_secret(&wrong_operator_key(), &instance, &file),
        NodeKeyFileError::KindMismatch
    );
}

/// Another network of the same id length: the id bytes are compared, not only
/// `n`.
#[test]
fn a_file_of_another_network_is_a_network_mismatch() {
    let key = operator_key(OPERATOR_KEY);
    let secret_file = node_secret_file(&key, &private(&NETWORK_ID));
    let seed_file = identity_file(&key, &private(&NETWORK_ID));
    let other = private(&OTHER_NETWORK_ID);
    assert_eq!(
        open_as_node_secret(&wrong_operator_key(), &other, &secret_file),
        NodeKeyFileError::NetworkMismatch
    );
    assert_eq!(
        open_as_identity(&wrong_operator_key(), &other, &seed_file),
        NodeKeyFileError::NetworkMismatch
    );
    let shorter = private(&NETWORK_ID[..15]);
    assert_eq!(
        open_as_node_secret(&wrong_operator_key(), &shorter, &secret_file),
        NodeKeyFileError::NetworkMismatch,
        "a prefix of the network id"
    );
}

#[test]
fn a_public_file_in_a_private_slot_is_a_network_mismatch() {
    let key = operator_key(OPERATOR_KEY);
    let file = node_secret_file(&key, &NodeInstance::Public);
    assert_eq!(
        open_as_node_secret(&wrong_operator_key(), &private(&NETWORK_ID), &file),
        NodeKeyFileError::NetworkMismatch
    );
}

#[test]
fn a_private_file_in_the_public_slot_is_a_network_mismatch() {
    let key = operator_key(OPERATOR_KEY);
    let file = identity_file(&key, &private(&NETWORK_ID));
    assert_eq!(
        open_as_identity(&wrong_operator_key(), &NodeInstance::Public, &file),
        NodeKeyFileError::NetworkMismatch
    );
}

/// `file` with its header replaced by the header of `kind` and `network_id`.
pub(crate) fn with_header(file: &[u8], old_n: usize, kind: u8, network_id: &[u8]) -> Vec<u8> {
    let mut edited = vec![
        0x01,
        kind,
        u8::try_from(network_id.len()).expect("short id"),
    ];
    edited.extend_from_slice(network_id);
    edited.extend_from_slice(&file[3 + old_n..]);
    edited
}

/// ADR 0031 section 5.2: a header edited to match the slot passes every
/// structural check and still fails the tag, because the AAD is built from the
/// slot: another network (same length), the public file moved to a private
/// slot, a private file moved to the public slot, and another kind.
#[test]
fn a_header_edited_to_match_the_slot_still_fails_the_tag() {
    let key = operator_key(OPERATOR_KEY);
    let secret_file = node_secret_file(&key, &private(&NETWORK_ID));
    let edited = with_header(&secret_file, 16, KIND_NODE_SECRET, &OTHER_NETWORK_ID);
    assert_eq!(
        open_as_node_secret(&key, &private(&OTHER_NETWORK_ID), &edited),
        NodeKeyFileError::TagMismatch,
        "other network"
    );
    let public_file = node_secret_file(&key, &NodeInstance::Public);
    let edited = with_header(&public_file, 0, KIND_NODE_SECRET, &NETWORK_ID);
    assert_eq!(
        open_as_node_secret(&key, &private(&NETWORK_ID), &edited),
        NodeKeyFileError::TagMismatch,
        "public to private"
    );
    let edited = with_header(&secret_file, 16, KIND_NODE_SECRET, &[]);
    assert_eq!(
        open_as_node_secret(&key, &NodeInstance::Public, &edited),
        NodeKeyFileError::TagMismatch,
        "private to public"
    );
    let edited = with_header(&secret_file, 16, KIND_IDENTITY, &NETWORK_ID);
    assert_eq!(
        open_as_identity(&key, &private(&NETWORK_ID), &edited),
        NodeKeyFileError::TagMismatch,
        "node secret to identity"
    );
}

/// ADR 0031 section 5.6 item 3: every changed byte of the nonce, the
/// ciphertext and the tag fails the tag, in both slots.
#[test]
fn every_changed_byte_of_nonce_ciphertext_and_tag_fails_the_tag() {
    let key = operator_key(OPERATOR_KEY);
    let instance = private(&NETWORK_ID);
    let secret_file = node_secret_file(&key, &instance);
    let seed_file = identity_file(&key, &instance);
    let body_start = 3 + NETWORK_ID.len();
    for index in body_start..secret_file.len() {
        let mut changed = secret_file.clone();
        changed[index] ^= 0x01;
        assert_eq!(
            open_as_node_secret(&key, &instance, &changed),
            NodeKeyFileError::TagMismatch,
            "node secret byte {index}"
        );
        let mut changed = seed_file.clone();
        changed[index] ^= 0x80;
        assert_eq!(
            open_as_identity(&key, &instance, &changed),
            NodeKeyFileError::TagMismatch,
            "identity byte {index}"
        );
    }
}

#[test]
fn a_wrong_operator_key_fails_the_tag() {
    let key = operator_key(OPERATOR_KEY);
    for instance in [NodeInstance::Public, private(&NETWORK_ID)] {
        let secret_file = node_secret_file(&key, &instance);
        assert_eq!(
            open_as_node_secret(&wrong_operator_key(), &instance, &secret_file),
            NodeKeyFileError::TagMismatch
        );
        let seed_file = identity_file(&key, &instance);
        assert_eq!(
            open_as_identity(&wrong_operator_key(), &instance, &seed_file),
            NodeKeyFileError::TagMismatch
        );
    }
}

/// ADR 0031 section 5.5 requirement 1: the seed is consumed once by a closure
/// that gets the 32 opened bytes, and the closure's value is returned.
#[test]
fn the_identity_seed_closure_gets_the_opened_bytes_and_returns_its_value() {
    let key = operator_key(OPERATOR_KEY);
    let instance = private(&NETWORK_ID);
    let seed_file = identity_file(&key, &instance);
    let first = open_identity_seed(&charter(), &key, &instance, &seed_file).expect("opens");
    let second = open_identity_seed(&charter(), &key, &instance, &seed_file).expect("opens");
    let first_bytes: [u8; 32] = first.with_keypair_bytes(|bytes| *bytes);
    let (second_bytes, marker) = second.with_keypair_bytes(|bytes| (*bytes, 7_u8));
    assert_eq!(first_bytes, second_bytes, "one file, one seed");
    assert_ne!(first_bytes, [0; 32]);
    assert_eq!(marker, 7);
}

/// ADR 0013 row 11: the node hedge key is derived from an opened node secret
/// with the charter (its value is the `S` of row 40, checked by the oracle).
#[test]
fn the_node_hedge_key_is_derived_from_an_opened_node_secret() {
    let key = operator_key(OPERATOR_KEY);
    let secret = node_secret(&key, &private(&NETWORK_ID));
    let _hedge_key: NodeHedgeKey = NodeHedgeKey::derive(&charter(), &secret);
}

/// ADR 0031 section 5.1 rules 1 and 4: an all-zero operator key block is
/// refused when read; a block with one non-zero byte at either end is a key.
#[test]
fn the_operator_key_block_refuses_all_zero() {
    let all_zero = LockedBytes::<32>::zeroed();
    assert!(matches!(
        OperatorKey::from_file_block(&charter(), all_zero),
        Err(NodeKeyFileError::AllZeroOperatorKey)
    ));
    for index in [0, 31] {
        let mut block = LockedBytes::<32>::zeroed();
        block.bytes_mut()[index] = 1;
        assert!(
            OperatorKey::from_file_block(&charter(), block).is_ok(),
            "byte {index} set"
        );
    }
}

/// ADR 0013 row 44: the host command's operator key comes from the aborting
/// draw path straight into the platform block (the planted draw lands there
/// as is), and two real draws differ and are not zero.
#[test]
fn draw_operator_key_fills_the_block_from_the_aborting_path() {
    let mut planted_block = LockedBytes::<32>::zeroed();
    planted([9; 32], || {
        draw_operator_key(&charter(), &mut planted_block);
    });
    assert_eq!(planted_block.bytes(), &[9; 32]);
    let mut first = LockedBytes::<32>::zeroed();
    let mut second = LockedBytes::<32>::zeroed();
    draw_operator_key(&charter(), &mut first);
    draw_operator_key(&charter(), &mut second);
    assert_ne!(first.bytes(), second.bytes());
    assert_ne!(first.bytes(), &[0; 32]);
}

/// The child side of the abort test: does nothing unless the parent test set
/// the variable.
const CHILD_VARIABLE: &str = "PIGEON_NODE_KEYS_ABORT_CHILD";

#[test]
fn operator_key_draw_child() {
    if std::env::var(CHILD_VARIABLE).as_deref() != Ok("zero-draw") {
        return;
    }
    let mut block = LockedBytes::<32>::zeroed();
    planted([0; 32], || draw_operator_key(&charter(), &mut block));
    // Reaching this line means the process was not stopped.
    std::process::exit(0);
}

/// ADR 0013 sections 3.6 and 3.7, row 44: an all-zero operator key draw ends
/// the process with an abort and the one fixed line, never a key.
#[test]
fn an_all_zero_operator_key_draw_aborts_the_process() {
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "node_keys::operator_key_draw_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_VARIABLE, "zero-draw")
        .output()
        .expect("the test binary runs");
    assert!(!output.status.success(), "the process went on");
    assert_ne!(output.status.code(), Some(101), "an abort, not a panic");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the operating-system random generator failed"),
        "{stderr}"
    );
}

/// The vector file holds the inputs the tests use, so the two cannot drift.
#[test]
fn the_oracle_inputs_are_the_test_inputs() {
    assert_eq!(from_hex(vector("operator-key")), OPERATOR_KEY);
    assert_eq!(from_hex(vector("network-id")), NETWORK_ID);
}

/// The agreed signatures of the node key functions (ADR 0031 sections 5.1,
/// 5.2 and 5.5): the charter first, the slot as a [`NodeInstance`], the file as
/// bytes, the operator key as the platform reader block.
#[test]
fn the_node_key_functions_have_their_agreed_signatures() {
    let _: fn(&NodeCharter, &mut LockedBytes<32>) = draw_operator_key;
    let _: fn(&NodeCharter, LockedBytes<32>) -> Result<OperatorKey, NodeKeyFileError> =
        OperatorKey::from_file_block;
    let _: fn(
        &NodeCharter,
        &OperatorKey,
        &NodeInstance,
        &[u8],
    ) -> Result<NodeSecret, NodeKeyFileError> = open_node_secret;
    let _: fn(
        &NodeCharter,
        &OperatorKey,
        &NodeInstance,
        &[u8],
    ) -> Result<NodeIdentitySeed, NodeKeyFileError> = open_identity_seed;
    let _: fn(&NodeCharter, &NodeSecret) -> NodeHedgeKey = NodeHedgeKey::derive;
    let _: fn(&NodeInstance) -> String = NodeInstance::locator;
}
