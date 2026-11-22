// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of the reply (ADR 0025 section 2.8.4) with real keys and grants:
//! what the writer produces, read back through a real libsignal session and
//! the plain ratchet unpad (padding version 2), and every rule the strict
//! reader enforces.

use pigeon_core::padding::{
    self, PADDED_PLAINTEXT_BYTES, PaddingError, RATCHET_HEADER_BYTES, SESSION_START_HEADER_BYTES,
};
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    mailbox_write_key::MailboxWriteKey,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::*;
use crate::linking::wire::test_support::manual_clock;

fn device_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("device key")
        .public_key()
        .expect("public key")
}

fn grant_for(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().expect("write key");
    WriteGrant::new(
        NetworkId::new(network.to_vec()).expect("network"),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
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
    assert!(parse_reply(&bytes).is_err());
}

#[test]
fn a_byte_after_the_last_grant_is_refused() {
    let key = device_key();
    let mut bytes = confirmed_bytes(&key, &[]);
    bytes.push(0);
    assert_eq!(parse_reply(&bytes).err(), Some(ReplyError::TrailingBytes));
}

#[test]
fn grants_out_of_order_or_repeating_a_network_are_refused_by_the_reader_and_the_writer() {
    let key = device_key();
    let (alpha, beta) = (grant_for(b"alpha"), grant_for(b"beta"));
    let again = grant_for(b"alpha");
    let encoded = |grants: &[&WriteGrant]| {
        let mut bytes = vec![1, 1];
        bytes.extend_from_slice(&key.serialize());
        bytes.push(u8::try_from(grants.len()).expect("few"));
        for grant in grants {
            bytes.extend_from_slice(&grant_bytes(grant));
        }
        bytes
    };
    assert_eq!(
        parse_reply(&encoded(&[&beta, &alpha])).err(),
        Some(ReplyError::GrantsNotAscending)
    );
    assert_eq!(
        parse_reply(&encoded(&[&alpha, &again])).err(),
        Some(ReplyError::GrantsNotAscending)
    );
    let alpha_two = grant_for(b"alpha");
    for grants in [[beta, alpha_two], [alpha, again]] {
        let refused = write_reply(&ReplyBody::Confirmed {
            device_key: &key,
            grants: &grants,
        });
        assert_eq!(refused.err(), Some(ReplyError::GrantsNotAscending));
    }
}

/// The wire record of a grant, read back through a real session.
fn grant_bytes(grant: &WriteGrant) -> Vec<u8> {
    let key = device_key();
    let bytes = confirmed_bytes(&key, std::slice::from_ref(grant));
    bytes[CONFIRMED_REPLY_HEADER_BYTES..].to_vec()
}

#[test]
fn a_grant_record_that_is_not_canonical_is_refused() {
    let key = device_key();
    let mut bytes = vec![1, 1];
    bytes.extend_from_slice(&key.serialize());
    bytes.push(1);
    bytes.extend_from_slice(&[9, 5, b'a', b'l', b'p', b'h', b'a']);
    assert!(matches!(parse_reply(&bytes), Err(ReplyError::Grant(_))));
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
/// makes of the reply, except the fresh bytes, which each padding draws anew
/// (review SL-PS024 F7).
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

/// The marker on `ConfirmedReply` is its grants' wipe (a `ReceivedWriteGrant`); the
/// destructuring names every field, so a field added later is classified here
/// (review SL-PS024 F6).
#[test]
fn the_secret_fields_of_a_confirmed_reply_are_wiped_holders() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    const _: fn(ConfirmedReply) = |reply| {
        let ConfirmedReply {
            device_key: _,
            grants: _,
        } = reply;
    };
    const _: fn(ConfirmedReply) -> Vec<ReceivedWriteGrant> = |reply| reply.grants;
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}
