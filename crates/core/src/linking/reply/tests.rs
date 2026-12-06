// SPDX-License-Identifier: AGPL-3.0-only
//! The strict reader of the reply (ADR 0025 section 2.8.4) on hand-built bytes
//! with real keys. The writer is in `pigeon-sdk`, where its bytes are read back
//! through a real session.

use pigeon_crypto::mothers;
use zeroize::ZeroizeOnDrop;

use super::*;
use crate::{
    linking::test_records::record,
    padding::{PADDED_PLAINTEXT_BYTES, RATCHET_HEADER_BYTES},
};

fn device_key() -> DeviceAuthPublicKey {
    mothers::device_auth_public_key()
}

/// A reply of kind "confirmed" with one record for each of `networks`.
fn confirmed(key: &DeviceAuthPublicKey, networks: &[&[u8]]) -> Vec<u8> {
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&key.serialize());
    bytes.push(u8::try_from(networks.len()).expect("few"));
    for network in networks {
        bytes.extend_from_slice(&record(network));
    }
    bytes
}

fn names(reply: &ConfirmedReply) -> Vec<&[u8]> {
    reply
        .grants()
        .iter()
        .map(|grant| grant.network_id().as_bytes())
        .collect()
}

#[test]
fn the_layout_has_the_lengths_of_the_rule() {
    assert_eq!(CONFIRMED_REPLY_HEADER_BYTES, 36);
    assert_eq!(REFUSED_REPLY_BYTES, [REPLY_VERSION, KIND_REFUSED].len());
}

#[test]
fn a_confirmed_reply_is_read_with_no_one_and_several_grants() {
    let cases: [&[&[u8]]; 3] = [&[], &[b"alpha"], &[b"alpha", b"beta"]];
    for networks in cases {
        let key = device_key();
        let bytes = confirmed(&key, networks);
        let ParsedReply::Confirmed(reply) = parse_reply(&bytes).expect("parses") else {
            panic!("kind");
        };
        assert_eq!(reply.device_key().serialize(), key.serialize());
        assert_eq!(names(&reply), networks);
        let (read_key, grants) = reply.into_parts();
        assert_eq!(read_key.serialize(), key.serialize());
        assert_eq!(grants.len(), networks.len());
    }
}

#[test]
fn a_refused_reply_is_exactly_version_and_kind() {
    assert!(matches!(parse_reply(&[1, 2]), Ok(ParsedReply::Refused)));
}

#[test]
fn grants_out_of_order_or_repeating_a_network_are_refused() {
    let cases: [&[&[u8]]; 2] = [&[b"beta", b"alpha"], &[b"alpha", b"alpha"]];
    for networks in cases {
        assert_eq!(
            parse_reply(&confirmed(&device_key(), networks)).err(),
            Some(ReplyError::GrantsNotAscending)
        );
    }
}

#[test]
fn the_reader_refuses_an_unknown_version_and_an_unknown_kind() {
    assert_eq!(parse_reply(&[2, 2]).err(), Some(ReplyError::UnknownVersion));
    assert_eq!(parse_reply(&[0, 2]).err(), Some(ReplyError::UnknownVersion));
    for kind in [0_u8, 3, 255] {
        assert_eq!(parse_reply(&[1, kind]).err(), Some(ReplyError::UnknownKind));
    }
    assert_eq!(parse_reply(&[]).err(), Some(ReplyError::Truncated));
    assert_eq!(parse_reply(&[1]).err(), Some(ReplyError::Truncated));
}

#[test]
fn a_refused_reply_with_a_byte_after_its_kind_is_refused() {
    assert_eq!(
        parse_reply(&[1, 2, 0]).err(),
        Some(ReplyError::TrailingBytes)
    );
}

#[test]
fn a_truncated_key_is_refused() {
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&device_key().serialize()[..32]);
    assert_eq!(parse_reply(&bytes).err(), Some(ReplyError::Truncated));
}

#[test]
fn a_key_that_is_not_canonical_is_refused() {
    let mut key = device_key().serialize();
    key[0] = 0x04;
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&key);
    bytes.push(0);
    assert_eq!(parse_reply(&bytes).err(), Some(ReplyError::KeyNotCanonical));
}

#[test]
fn a_grant_count_above_the_grants_present_is_refused() {
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&device_key().serialize());
    bytes.push(1);
    assert_eq!(
        parse_reply(&bytes).err(),
        Some(ReplyError::Grant(WriteGrantError::Truncated))
    );
}

#[test]
fn a_byte_after_the_last_grant_is_refused() {
    let key = device_key();
    let mut bytes = confirmed(&key, &[]);
    bytes.push(0);
    assert_eq!(parse_reply(&bytes).err(), Some(ReplyError::TrailingBytes));
}

#[test]
fn a_grant_record_that_is_not_canonical_is_refused() {
    let key = device_key();
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&key.serialize());
    bytes.push(1);
    bytes.extend_from_slice(&[9, 5, b'a', b'l', b'p', b'h', b'a']);
    assert!(matches!(
        parse_reply(&bytes),
        Err(ReplyError::Grant(WriteGrantError::UnsupportedVersion))
    ));
}

#[test]
fn a_plaintext_that_is_not_canonically_padded_is_refused() {
    let reply = [REPLY_VERSION, 2];
    let mut padded = padding::pad_ratchet(&reply).expect("padded");
    assert!(read_padded_reply(&padded).is_ok());
    let last = padded.len() - 1;
    padded[last] = 1;
    assert_eq!(
        read_padded_reply(&padded).err(),
        Some(ReplyError::Padding(PaddingError::NonZeroPadding))
    );
    let mut large = vec![0_u8; PADDED_PLAINTEXT_BYTES[1]];
    large[0] = 2;
    large[4] = 2;
    large[RATCHET_HEADER_BYTES] = REPLY_VERSION;
    large[RATCHET_HEADER_BYTES + 1] = 2;
    assert_eq!(
        read_padded_reply(&large).err(),
        Some(ReplyError::Padding(PaddingError::NonMinimalSize))
    );
    assert_eq!(
        read_padded_reply(&reply).err(),
        Some(ReplyError::Padding(PaddingError::NotAPaddedSize))
    );
}

/// The marker on `ConfirmedReply` is its grants' wipe (a `ReceivedWriteGrant`); the
/// destructuring names every field, so a field added later is classified here.
#[test]
fn the_secret_fields_of_a_confirmed_reply_are_wiped_holders() {
    const _: fn(ConfirmedReply) -> Vec<ReceivedWriteGrant> =
        |ConfirmedReply {
             device_key: _,
             grants,
         }| grants;
    assert!(implements!(ReceivedWriteGrant: ZeroizeOnDrop));
}

#[test]
fn the_holders_implement_no_copy_or_print() {
    assert!(!implements!(ConfirmedReply: Clone));
    assert!(!implements!(ConfirmedReply: std::fmt::Debug));
    assert!(!implements!(ConfirmedReply: std::fmt::Display));
    assert!(!implements!(ParsedReply: Clone));
    assert!(!implements!(ParsedReply: std::fmt::Debug));
    assert!(!implements!(ParsedReply: std::fmt::Display));
}
