// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of the reply (ADR 0025 section 2.8.4) with real keys and grants:
//! what the writer produces, read back through a real libsignal session and
//! the plain ratchet unpad (padding version 2) and the strict reader of
//! `pigeon-core`.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use pigeon_core::{
    linking::reply::{KIND_REFUSED, ParsedReply, REFUSED_REPLY_BYTES, parse_reply},
    padding::{
        PADDED_PLAINTEXT_BYTES, PaddingError, RATCHET_HEADER_BYTES, SESSION_START_HEADER_BYTES,
    },
};
use pigeon_crypto::{mailbox_write_key::MailboxWriteKey, write_grant::WriteGrantError};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::*;
use crate::linking::wire::test_support::manual_clock;
use crate::test_support::seed::permanent_key;

/// The key of a device as the reply carries it: the SDK type of the shared test key.
fn device_key() -> DeviceAuthPublicKey {
    SdkDeviceAuthPublicKey::from_crypto(permanent_key())
}

fn grant_for(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().expect("write key");
    WriteGrant::new(
        NetworkId::new(network.to_vec()).expect("network"),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
        crate::grant_node::node_for_tests(1),
    )
}

/// The reply bytes the writer produced, read back as a receiver would: the
/// payload is encrypted on a real session and decrypted on the other side.
fn unpadded(payload: &SecretPayload) -> Vec<u8> {
    let clock = manual_clock();
    let plaintext = crate::linking::wire::test_support::through_a_session(payload, &clock);
    padding::unpad_ratchet(&plaintext)
        .expect("canonical padding")
        .to_vec()
}

fn confirmed_bytes(key: &DeviceAuthPublicKey, grants: &[WriteGrant]) -> Vec<u8> {
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: key,
        grants,
    })
    .expect("written");
    unpadded(&payload)
}

#[test]
fn the_refused_body_of_the_crypto_crate_is_the_version_and_kind_the_reader_of_core_takes() {
    // The writer writes `REFUSED_REPLY_BODY` and the reader of `pigeon-core`
    // takes exactly the version and the kind; one pin keeps the two
    // definitions equal.
    assert_eq!(REFUSED_REPLY_BODY, [REPLY_VERSION, KIND_REFUSED]);
    assert_eq!(REFUSED_REPLY_BODY.len(), REFUSED_REPLY_BYTES);
}

#[test]
fn a_confirmed_reply_round_trips_with_no_one_and_several_grants() {
    for networks in [
        vec![],
        vec![b"alpha".to_vec()],
        vec![b"alpha".to_vec(), b"beta".to_vec()],
    ] {
        let key = device_key();
        let grants: Vec<WriteGrant> = networks.iter().map(|n| grant_for(n)).collect();
        let bytes = confirmed_bytes(&key, &grants);
        let expected = CONFIRMED_REPLY_HEADER_BYTES
            + grants.iter().map(WriteGrant::encoded_len).sum::<usize>();
        assert_eq!(bytes.len(), expected);
        let ParsedReply::Confirmed(reply) = parse_reply(&bytes).expect("parses") else {
            panic!("kind");
        };
        assert_eq!(reply.device_key().serialize(), key.serialize());
        let names: Vec<&[u8]> = reply
            .grants()
            .iter()
            .map(|g| g.network_id().as_bytes())
            .collect();
        assert_eq!(
            names,
            networks.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );
    }
}

#[test]
fn a_refused_reply_is_exactly_two_bytes_in_the_smallest_bucket() {
    let payload = write_reply(&ReplyBody::Refused).expect("written");
    let bytes = unpadded(&payload);
    assert_eq!(bytes, vec![REPLY_VERSION, 2]);
    assert_eq!(bytes, REFUSED_REPLY_BODY);
    assert!(matches!(parse_reply(&bytes), Ok(ParsedReply::Refused)));
}

#[test]
fn the_padded_plaintext_is_the_smallest_size_and_unpads_canonically() {
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: &device_key(),
        grants: &[grant_for(b"alpha")],
    })
    .expect("written");
    assert_eq!(payload.len(), PADDED_PLAINTEXT_BYTES[0]);
}

#[test]
fn grants_out_of_order_or_repeating_a_network_are_refused_by_the_writer() {
    let key = device_key();
    for networks in [[b"beta".as_slice(), b"alpha"], [b"alpha", b"alpha"]] {
        let grants = networks.map(grant_for);
        let refused = write_reply(&ReplyBody::Confirmed {
            device_key: &key,
            grants: &grants,
        });
        assert_eq!(refused.err(), Some(ReplyError::GrantsNotAscending));
    }
}

/// The grants of a reply of exactly `reply_bytes` bytes: five networks in
/// ascending order whose id lengths make the sizes add up.
fn grants_for_reply_of(reply_bytes: usize) -> Vec<WriteGrant> {
    const COUNT: usize = 5;
    let fixed = grant_for(b"a").encoded_len() - 1;
    let total_ids = reply_bytes - CONFIRMED_REPLY_HEADER_BYTES - COUNT * fixed;
    let base = total_ids / COUNT;
    let extra = total_ids % COUNT;
    (0..COUNT)
        .map(|index| {
            let length = base + usize::from(index < extra);
            assert!((1..=255).contains(&length), "an id of {length} bytes");
            let marker = u8::try_from(index + 1).expect("small");
            grant_for(&vec![marker; length])
        })
        .collect()
}

/// The writer builds the padded plaintext inside a `SecretPayload`; at the
/// edge of a bucket it must still be the byte string `padding::pad_ratchet`
/// makes of the reply, except the fresh bytes, which each padding draws anew.
#[test]
fn the_written_plaintext_equals_the_normal_padding_of_the_reply_at_the_bucket_edge() {
    let clock = manual_clock();
    let key = device_key();
    let largest_in_the_smallest_bucket = PADDED_PLAINTEXT_BYTES[0] - RATCHET_HEADER_BYTES;
    assert_eq!(largest_in_the_smallest_bucket, 1_008);
    for (reply_bytes, bucket) in [
        (largest_in_the_smallest_bucket, 0),
        (largest_in_the_smallest_bucket + 1, 1),
    ] {
        let grants = grants_for_reply_of(reply_bytes);
        let payload = write_reply(&ReplyBody::Confirmed {
            device_key: &key,
            grants: &grants,
        })
        .expect("written");
        assert_eq!(payload.len(), PADDED_PLAINTEXT_BYTES[bucket]);
        let written = crate::linking::wire::test_support::through_a_session(&payload, &clock);
        let reply = padding::unpad_ratchet(&written)
            .expect("canonical padding")
            .to_vec();
        assert_eq!(reply.len(), reply_bytes);
        assert_eq!(&reply[..2], &[REPLY_VERSION, KIND_CONFIRMED]);
        assert_eq!(&reply[2..35], key.serialize().as_slice());
        let normal = padding::pad_ratchet(&reply).expect("padded");
        assert_eq!(written.len(), normal.len());
        assert_eq!(
            written[..SESSION_START_HEADER_BYTES],
            normal[..SESSION_START_HEADER_BYTES],
            "version and length"
        );
        assert_eq!(
            written[RATCHET_HEADER_BYTES..],
            normal[RATCHET_HEADER_BYTES..],
            "the reply and the zero tail"
        );
    }
}

#[test]
fn every_refusal_of_the_reader_becomes_the_refusal_of_the_same_name_and_text() {
    let cases = [
        (ReplyReadError::UnknownVersion, ReplyError::UnknownVersion),
        (ReplyReadError::UnknownKind, ReplyError::UnknownKind),
        (ReplyReadError::Truncated, ReplyError::Truncated),
        (ReplyReadError::TrailingBytes, ReplyError::TrailingBytes),
        (ReplyReadError::KeyNotCanonical, ReplyError::KeyNotCanonical),
        (
            ReplyReadError::GrantsNotAscending,
            ReplyError::GrantsNotAscending,
        ),
        (
            ReplyReadError::Grant(WriteGrantError::Truncated),
            ReplyError::Grant(WriteGrantError::Truncated),
        ),
        (
            ReplyReadError::Padding(PaddingError::NonZeroPadding),
            ReplyError::Padding(PaddingError::NonZeroPadding),
        ),
    ];
    for (lower, expected) in cases {
        assert_eq!(lower.to_string(), expected.to_string());
        assert_eq!(reply_error(lower), expected);
    }
}
