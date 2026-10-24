// SPDX-License-Identifier: AGPL-3.0-only
//! One value, one encoding (handbook canonical-form rule; ADR 0021 §2.3: "the
//! canonical protobuf re-encoding"). A message that decodes but is not the
//! exact bytes the encoder would write is refused, so nothing hashed or signed
//! from it can have a second form.

use super::*;

fn valid_put_bytes() -> Vec<u8> {
    Request::Put(put()).encode().unwrap()
}

#[test]
fn an_unknown_field_after_a_valid_request_is_refused() {
    let mut bytes = Request::Get(get()).encode().unwrap();
    bytes.extend_from_slice(&[0x78, 0x01]); // field 15, varint 1
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn an_unknown_field_inside_a_request_is_refused() {
    let mut inner = wire::GetRequest {
        mailbox_id: vec![7; 32],
        auth_proof: vec![5; 64],
        challenge_nonce: vec![8; 32],
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x78, 0x01]);
    let mut bytes = vec![0x12];
    prost::encoding::encode_varint(inner.len() as u64, &mut bytes);
    bytes.extend_from_slice(&inner);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_default_value_written_out_is_refused() {
    // `replica = false` (field 3) spelled out; proto3 writes nothing.
    let mut inner = wire::PutRequest {
        mailbox_id: vec![7; 32],
        blob: vec![1; 8],
        replica: false,
        timestamp_ms: 5,
        signature: vec![4; 64],
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x18, 0x00]);
    let mut bytes = vec![0x0a, u8::try_from(inner.len()).unwrap()];
    bytes.extend_from_slice(&inner);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_non_minimal_varint_is_refused() {
    // `node_time_ms = 5` as 0x85 0x00 instead of 0x05.
    let bytes = [0x4a, 0x03, 0x08, 0x85, 0x00];
    assert_eq!(decode_response_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_record_with_a_non_minimal_version_is_refused() {
    let mut bytes = record().encode();
    // The version is field 2 right after the 35-byte first field: 0x10 0x01.
    assert_eq!(&bytes[35..37], &[0x10, 0x01]);
    bytes.splice(35..37, [0x10, 0x81, 0x00]);
    assert_eq!(
        RegistrationRecord::decode(&bytes),
        Err(MailboxV1Error::NotCanonical)
    );
}

#[test]
fn a_record_with_reordered_fields_is_refused() {
    let canonical = record().encode();
    let (first, rest) = canonical.split_at(35);
    let mut reordered = rest.to_vec();
    reordered.extend_from_slice(first);
    assert_eq!(
        RegistrationRecord::decode(&reordered),
        Err(MailboxV1Error::NotCanonical)
    );
}

#[test]
fn a_record_with_an_unknown_trailing_field_is_refused() {
    let mut bytes = record().encode();
    bytes.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(
        RegistrationRecord::decode(&bytes),
        Err(MailboxV1Error::NotCanonical)
    );
}

#[test]
fn two_bodies_in_one_response_envelope_are_refused() {
    // Protobuf would let the second body silently replace the first.
    let mut bytes = Response::Put.encode().unwrap();
    bytes.extend(Response::Register.encode().unwrap());
    assert_eq!(decode_response_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn two_bodies_in_one_request_envelope_are_refused() {
    // Refused by the cap of the last body (`TooLarge`) or by the canonical
    // check; never accepted as the last body alone.
    let mut bytes = Request::Get(get()).encode().unwrap();
    bytes.extend(
        Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id()))
            .encode()
            .unwrap(),
    );
    assert!(Request::decode(&bytes).is_err());
}

#[test]
fn a_put_intro_with_a_replica_flag_is_refused() {
    // An intro write never has replica treatment: the message has no such
    // field, so a sender that adds one (field 5) is not canonical.
    let mut inner = wire::PutIntroRequest {
        account_id: vec![0xA0; 32],
        device_id: 3,
        ticket: vec![6; 32],
        blob: vec![1; 8],
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x28, 0x01]);
    let mut bytes = vec![0x32, u8::try_from(inner.len()).unwrap()];
    bytes.extend_from_slice(&inner);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn a_repeated_field_is_refused() {
    let mut inner = wire::ChallengeRequest {
        purpose: 1,
        subject: vec![9; 32],
    }
    .encode_to_vec();
    inner.extend_from_slice(&[0x08, 0x01]); // purpose twice
    let mut bytes = vec![0x1a, u8::try_from(inner.len()).unwrap()];
    bytes.extend_from_slice(&inner);
    assert_eq!(decode_request_error(&bytes), MailboxV1Error::NotCanonical);
}

#[test]
fn trailing_bytes_after_a_response_are_refused() {
    let mut bytes = Response::Put.encode().unwrap();
    bytes.push(0x00);
    assert!(Response::decode(&bytes).is_err());
}

#[test]
fn every_valid_encoding_is_its_own_canonical_form() {
    for request in all_requests() {
        let bytes = request.encode().unwrap();
        let again = Request::decode(&bytes).unwrap().encode().unwrap();
        assert_eq!(again, bytes);
    }
    let bytes = valid_put_bytes();
    assert_eq!(Request::decode(&bytes).unwrap().encode().unwrap(), bytes);
}
