// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox confirm and the intro confirm (ADR 0021 §2.7, §2.8, §2.12):
//! pinned field numbers, the caps applied from the first byte, exact lengths,
//! the list rules (1 to 64 values, strictly ascending), the device id as
//! received, one encoding per value, and refusals that carry no input byte.

use super::*;
use crate::mailbox_v1::{
    MailboxField,
    limits::{
        MAX_CONFIRM_INTRO_REQUEST_BYTES, MAX_CONFIRM_MAILBOX_REQUEST_BYTES, MAX_GET_BLOBS,
        MAX_SMALL_RESPONSE_BYTES,
    },
};

/// The first byte of each confirm envelope: field 12 and 13, wire type 2.
const CONFIRM_MAILBOX_TAG: u8 = 0x62;
const CONFIRM_INTRO_TAG: u8 = 0x6a;

/// The raw fields of a `ConfirmMailboxRequest`, valid unless a test changes one.
fn raw_mailbox() -> wire::ConfirmMailboxRequest {
    wire::ConfirmMailboxRequest {
        mailbox_id: vec![7; MAILBOX_ID_BYTES],
        confirm_ts: 1_761_300_000_456,
        digests: raw_list(&[1, 2]),
        signature: vec![0x9A; SIGNATURE_BYTES],
    }
}

/// The raw fields of a `ConfirmIntroRequest`, valid unless a test changes one.
fn raw_intro() -> wire::ConfirmIntroRequest {
    wire::ConfirmIntroRequest {
        account_id: vec![0xA0; ACCOUNT_ID_BYTES],
        device_id: 3,
        names: raw_list(&[1, 2]),
        auth_proof: vec![0x9B; SIGNATURE_BYTES],
        challenge_nonce: vec![8; CHALLENGE_NONCE_BYTES],
    }
}

/// 32-byte values whose first bytes are `firsts`, in that order.
fn raw_list(firsts: &[u8]) -> Vec<Vec<u8>> {
    firsts
        .iter()
        .map(|first| {
            let mut value = vec![0_u8; 32];
            value[0] = *first;
            value
        })
        .collect()
}

/// `count` strictly ascending 32-byte values.
fn raw_ascending(count: usize) -> Vec<Vec<u8>> {
    let firsts: Vec<u8> = (1..=count)
        .map(|index| u8::try_from(index).expect("at most 255 values in a test"))
        .collect();
    raw_list(&firsts)
}

fn mailbox_envelope(message: wire::ConfirmMailboxRequest) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::ConfirmMailbox(message))
}

fn intro_envelope(message: wire::ConfirmIntroRequest) -> Vec<u8> {
    request_envelope(wire::mailbox_request::Body::ConfirmIntro(message))
}

/// An envelope of the body field `tag` around `inner`, the raw body bytes.
fn envelope_around(tag: u8, inner: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    prost::encoding::encode_varint(u64::try_from(inner.len()).unwrap(), &mut bytes);
    bytes.extend_from_slice(inner);
    bytes
}

/// The largest legal mailbox confirm: 64 digests and the longest time.
fn largest_mailbox() -> Request {
    Request::ConfirmMailbox(ConfirmMailbox {
        confirm_ts_ms: u64::MAX,
        digests: MailboxBlobDigests::new(ascending_digests(MAX_GET_BLOBS)).unwrap(),
        ..confirm_mailbox()
    })
}

/// The largest legal intro confirm: 64 names and the largest device id.
fn largest_intro() -> Request {
    Request::ConfirmIntro(ConfirmIntro {
        device_id: 127,
        names: IntroBlobNames::new(ascending_names(MAX_GET_BLOBS)).unwrap(),
        ..confirm_intro()
    })
}

#[test]
fn the_confirm_requests_and_responses_are_pinned_to_envelope_fields_12_13_14_15() {
    let mailbox = Request::ConfirmMailbox(confirm_mailbox()).encode().unwrap();
    assert_eq!(mailbox[0], CONFIRM_MAILBOX_TAG);
    let intro = Request::ConfirmIntro(confirm_intro()).encode().unwrap();
    assert_eq!(intro[0], CONFIRM_INTRO_TAG);
    assert_eq!(Response::ConfirmMailbox.encode().unwrap(), [0x72, 0x00]);
    assert_eq!(Response::ConfirmIntro.encode().unwrap(), [0x7a, 0x00]);
}

#[test]
fn a_mailbox_confirm_of_64_digests_fits_its_cap_2960_and_roundtrips() {
    assert_eq!(MAX_CONFIRM_MAILBOX_REQUEST_BYTES, 2960);
    let request = largest_mailbox();
    let bytes = request.encode().unwrap();
    assert!(
        bytes.len() <= MAX_CONFIRM_MAILBOX_REQUEST_BYTES,
        "{}",
        bytes.len()
    );
    assert_eq!(Request::decode(&bytes), Ok(request));
}

#[test]
fn an_intro_confirm_of_64_names_fits_its_cap_3004_and_roundtrips() {
    assert_eq!(MAX_CONFIRM_INTRO_REQUEST_BYTES, 3004);
    let request = largest_intro();
    let bytes = request.encode().unwrap();
    assert!(
        bytes.len() <= MAX_CONFIRM_INTRO_REQUEST_BYTES,
        "{}",
        bytes.len()
    );
    assert_eq!(Request::decode(&bytes), Ok(request));
}

/// The confirm tag and zero bytes, one over the cap: only the cap that the
/// first byte names refuses it as too large. Behind any larger cap the
/// one-body check would answer instead (an empty body, then bytes after it).
#[test]
fn a_mailbox_confirm_tag_over_its_cap_is_refused_before_protobuf_reads_it() {
    let mut bytes = vec![0_u8; MAX_CONFIRM_MAILBOX_REQUEST_BYTES + 1];
    bytes[0] = CONFIRM_MAILBOX_TAG;
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: 2961,
            max: 2960
        }
    );
}

#[test]
fn an_intro_confirm_tag_over_its_cap_is_refused_before_protobuf_reads_it() {
    let mut bytes = vec![0_u8; MAX_CONFIRM_INTRO_REQUEST_BYTES + 1];
    bytes[0] = CONFIRM_INTRO_TAG;
    assert_eq!(
        decode_request_error(&bytes),
        MailboxV1Error::TooLarge {
            len: 3005,
            max: 3004
        }
    );
}

#[test]
fn a_confirm_of_no_digest_or_name_is_refused() {
    let mailbox = mailbox_envelope(wire::ConfirmMailboxRequest {
        digests: Vec::new(),
        ..raw_mailbox()
    });
    assert_eq!(
        decode_request_error(&mailbox),
        MailboxV1Error::ConfirmNameCount(0)
    );
    let intro = intro_envelope(wire::ConfirmIntroRequest {
        names: Vec::new(),
        ..raw_intro()
    });
    assert_eq!(
        decode_request_error(&intro),
        MailboxV1Error::ConfirmNameCount(0)
    );
    assert_eq!(
        MailboxBlobDigests::new(Vec::new()),
        Err(MailboxV1Error::ConfirmNameCount(0))
    );
}

#[test]
fn a_confirm_of_65_digests_or_names_is_refused() {
    let mailbox = mailbox_envelope(wire::ConfirmMailboxRequest {
        digests: raw_ascending(MAX_GET_BLOBS + 1),
        ..raw_mailbox()
    });
    assert!(mailbox.len() <= MAX_CONFIRM_MAILBOX_REQUEST_BYTES);
    assert_eq!(
        decode_request_error(&mailbox),
        MailboxV1Error::ConfirmNameCount(65)
    );
    let intro = intro_envelope(wire::ConfirmIntroRequest {
        names: raw_ascending(MAX_GET_BLOBS + 1),
        ..raw_intro()
    });
    assert!(intro.len() <= MAX_CONFIRM_INTRO_REQUEST_BYTES);
    assert_eq!(
        decode_request_error(&intro),
        MailboxV1Error::ConfirmNameCount(65)
    );
}

#[test]
fn an_out_of_order_digest_or_name_list_is_refused() {
    let mailbox = mailbox_envelope(wire::ConfirmMailboxRequest {
        digests: raw_list(&[2, 1]),
        ..raw_mailbox()
    });
    assert_eq!(
        decode_request_error(&mailbox),
        MailboxV1Error::ConfirmNamesNotAscending
    );
    let intro = intro_envelope(wire::ConfirmIntroRequest {
        names: raw_list(&[2, 1]),
        ..raw_intro()
    });
    assert_eq!(
        decode_request_error(&intro),
        MailboxV1Error::ConfirmNamesNotAscending
    );
}

#[test]
fn a_repeated_digest_or_name_is_refused() {
    let mailbox = mailbox_envelope(wire::ConfirmMailboxRequest {
        digests: raw_list(&[1, 1]),
        ..raw_mailbox()
    });
    assert_eq!(
        decode_request_error(&mailbox),
        MailboxV1Error::ConfirmNamesNotAscending
    );
    let intro = intro_envelope(wire::ConfirmIntroRequest {
        names: raw_list(&[1, 1]),
        ..raw_intro()
    });
    assert_eq!(
        decode_request_error(&intro),
        MailboxV1Error::ConfirmNamesNotAscending
    );
}

#[test]
fn a_confirm_field_of_a_wrong_length_is_refused() {
    let wrong_length = |field, len| MailboxV1Error::FieldLength { field, len };
    let mailbox_cases = [
        (
            wire::ConfirmMailboxRequest {
                mailbox_id: vec![7; 31],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::MailboxId, 31),
        ),
        (
            wire::ConfirmMailboxRequest {
                mailbox_id: vec![7; 33],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::MailboxId, 33),
        ),
        (
            wire::ConfirmMailboxRequest {
                digests: vec![vec![1; 31]],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::BlobDigest, 31),
        ),
        (
            wire::ConfirmMailboxRequest {
                digests: vec![vec![1; 33]],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::BlobDigest, 33),
        ),
        (
            wire::ConfirmMailboxRequest {
                signature: vec![0x9A; 63],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::Signature, 63),
        ),
        (
            wire::ConfirmMailboxRequest {
                signature: vec![0x9A; 65],
                ..raw_mailbox()
            },
            wrong_length(MailboxField::Signature, 65),
        ),
    ];
    for (message, error) in mailbox_cases {
        assert_eq!(decode_request_error(&mailbox_envelope(message)), error);
    }
    let intro_cases = [
        (
            wire::ConfirmIntroRequest {
                account_id: vec![0xA0; 31],
                ..raw_intro()
            },
            wrong_length(MailboxField::AccountId, 31),
        ),
        (
            wire::ConfirmIntroRequest {
                names: vec![vec![1; 31]],
                ..raw_intro()
            },
            wrong_length(MailboxField::BlobName, 31),
        ),
        (
            wire::ConfirmIntroRequest {
                auth_proof: vec![0x9B; 65],
                ..raw_intro()
            },
            wrong_length(MailboxField::Signature, 65),
        ),
        (
            wire::ConfirmIntroRequest {
                challenge_nonce: vec![8; 31],
                ..raw_intro()
            },
            wrong_length(MailboxField::ChallengeNonce, 31),
        ),
    ];
    for (message, error) in intro_cases {
        assert_eq!(decode_request_error(&intro_envelope(message)), error);
    }
}

#[test]
fn a_trailing_byte_after_the_body_is_not_canonical() {
    for request in [
        Request::ConfirmMailbox(confirm_mailbox()),
        Request::ConfirmIntro(confirm_intro()),
    ] {
        let mut bytes = request.encode().unwrap();
        bytes.push(0);
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::NotCanonical,
            "{request:?}"
        );
    }
}

#[test]
fn an_unknown_field_inside_a_confirm_body_is_not_canonical() {
    let mut inner = raw_mailbox().encode_to_vec();
    inner.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(
        decode_request_error(&envelope_around(CONFIRM_MAILBOX_TAG, &inner)),
        MailboxV1Error::NotCanonical
    );
    let mut inner = raw_intro().encode_to_vec();
    inner.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(
        decode_request_error(&envelope_around(CONFIRM_INTRO_TAG, &inner)),
        MailboxV1Error::NotCanonical
    );
}

#[test]
fn an_explicit_zero_confirm_ts_field_is_not_canonical() {
    // Field 2, varint 0: the value protobuf leaves out, written out.
    let mut inner = wire::ConfirmMailboxRequest {
        confirm_ts: 0,
        ..raw_mailbox()
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x10, 0x00]);
    assert_eq!(
        decode_request_error(&envelope_around(CONFIRM_MAILBOX_TAG, &inner)),
        MailboxV1Error::NotCanonical
    );
}

#[test]
fn an_overlong_varint_is_not_canonical() {
    // The time 1 and the device id 3, each as a two-byte varint.
    let mut inner = wire::ConfirmMailboxRequest {
        confirm_ts: 0,
        ..raw_mailbox()
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x10, 0x81, 0x00]);
    assert_eq!(
        decode_request_error(&envelope_around(CONFIRM_MAILBOX_TAG, &inner)),
        MailboxV1Error::NotCanonical
    );
    let mut inner = wire::ConfirmIntroRequest {
        device_id: 0,
        ..raw_intro()
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x10, 0x83, 0x00]);
    assert_eq!(
        decode_request_error(&envelope_around(CONFIRM_INTRO_TAG, &inner)),
        MailboxV1Error::NotCanonical
    );
}

#[test]
fn an_intro_confirm_device_id_0_128_or_256_is_refused() {
    // 256 is refused as received, never narrowed to 0 first.
    for device_id in [0_u32, 128, 256] {
        let bytes = intro_envelope(wire::ConfirmIntroRequest {
            device_id,
            ..raw_intro()
        });
        assert_eq!(
            decode_request_error(&bytes),
            MailboxV1Error::InvalidDeviceId(device_id)
        );
    }
}

#[test]
fn an_unknown_first_byte_is_refused_before_protobuf() {
    // Field 14 and 15 are no request body: a one-byte tag of another field
    // is not canonical, a byte that is no one-byte tag is malformed.
    let valid = Request::ConfirmMailbox(confirm_mailbox()).encode().unwrap();
    for (first, error) in [
        (0x72, MailboxV1Error::NotCanonical),
        (0x7a, MailboxV1Error::NotCanonical),
        (0x82, MailboxV1Error::Malformed),
    ] {
        let mut bytes = valid.clone();
        bytes[0] = first;
        assert_eq!(decode_request_error(&bytes), error, "{first:#04x}");
    }
}

#[test]
fn the_confirm_responses_fit_the_small_cap() {
    for response in [Response::ConfirmMailbox, Response::ConfirmIntro] {
        let bytes = response.encode().unwrap();
        assert!(bytes.len() <= MAX_SMALL_RESPONSE_BYTES);
        assert_eq!(Response::decode(&bytes), Ok(response));
    }
}

/// The canonical property of the wire: a changed byte is either refused, or
/// another valid request whose own encoding is exactly the changed bytes. "Is
/// refused after any change" does not hold for the wire, because a changed
/// digest byte is another valid request (the signature then fails at the node).
#[test]
fn every_one_byte_change_of_a_confirm_is_refused_or_another_value_that_reencodes_to_it() {
    for request in [largest_mailbox(), largest_intro()] {
        let bytes = request.encode().unwrap();
        for position in 0..bytes.len() {
            for mask in [0x01_u8, 0x80, 0xFF] {
                let mut changed = bytes.clone();
                changed[position] ^= mask;
                if let Ok(other) = Request::decode(&changed) {
                    assert_ne!(other, request, "position {position} mask {mask:#04x}");
                    assert_eq!(
                        other.encode().unwrap(),
                        changed,
                        "position {position} mask {mask:#04x}"
                    );
                }
            }
        }
    }
}

/// Every refusal is one exact variant, and the error type has no field that
/// could hold input bytes (it is `Copy`, its fields are counts and names).
#[test]
fn a_confirm_refusal_carries_no_input_byte() {
    const fn carries_no_heap_data<T: Copy>() {}
    carries_no_heap_data::<MailboxV1Error>();
    let cases = [
        (
            mailbox_envelope(wire::ConfirmMailboxRequest {
                digests: raw_list(&[0xEE, 0xEE]),
                ..raw_mailbox()
            }),
            MailboxV1Error::ConfirmNamesNotAscending,
        ),
        (
            mailbox_envelope(wire::ConfirmMailboxRequest {
                mailbox_id: vec![0xEE; 40],
                ..raw_mailbox()
            }),
            MailboxV1Error::FieldLength {
                field: MailboxField::MailboxId,
                len: 40,
            },
        ),
        (
            intro_envelope(wire::ConfirmIntroRequest {
                challenge_nonce: vec![0xEE; 40],
                ..raw_intro()
            }),
            MailboxV1Error::FieldLength {
                field: MailboxField::ChallengeNonce,
                len: 40,
            },
        ),
    ];
    for (bytes, error) in cases {
        let refused = decode_request_error(&bytes);
        assert_eq!(refused, error);
        let shown = format!("{refused} {refused:?}");
        assert!(!shown.to_lowercase().contains("ee"), "{shown}");
    }
}

#[test]
fn the_debug_of_a_confirm_shows_no_signature_proof_account_or_nonce() {
    let mailbox = format!("{:?}", Request::ConfirmMailbox(confirm_mailbox()));
    assert!(!mailbox.contains("signature"), "{mailbox}");
    assert!(mailbox.contains("count: 2"), "{mailbox}");
    let intro = format!("{:?}", Request::ConfirmIntro(confirm_intro()));
    for hidden in ["account_id", "auth_proof", "challenge_nonce"] {
        assert!(!intro.contains(hidden), "{intro}");
    }
    assert!(intro.contains("device_id: 3"), "{intro}");
}
