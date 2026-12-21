// SPDX-License-Identifier: AGPL-3.0-only
//! Every message survives encode and decode, the field numbers are pinned by
//! golden bytes, and `Debug` never shows a blob or signature byte.

use super::*;

#[test]
fn every_request_roundtrips() {
    for request in all_requests() {
        let bytes = request.encode().expect("a valid request encodes");
        assert_decodes_to(&bytes, &request);
    }
}

#[test]
fn every_response_roundtrips() {
    for response in all_responses() {
        let bytes = response.encode().expect("a valid response encodes");
        assert_eq!(Response::decode(&bytes), Ok(response));
    }
}

#[test]
fn the_replica_flag_of_a_put_survives_the_roundtrip() {
    let mut replica = put();
    replica.replica = true;
    let bytes = Request::Put(replica.clone()).encode().unwrap();
    assert_decodes_to(&bytes, &Request::Put(replica));
}

#[test]
fn a_timestamp_refusal_carries_the_node_time() {
    let bytes = Response::TimestampRefused {
        node_time_ms: 1_761_300_000_123,
    }
    .encode()
    .unwrap();
    assert_eq!(
        Response::decode(&bytes),
        Ok(Response::TimestampRefused {
            node_time_ms: 1_761_300_000_123
        })
    );
}

#[test]
fn a_challenge_request_is_pinned_to_its_field_numbers() {
    // Envelope field 3, then purpose (field 1) = 1 and subject (field 2).
    let mut expected = vec![0x1a, 0x24, 0x08, 0x01, 0x12, 0x20];
    expected.extend_from_slice(&[7; MAILBOX_ID_BYTES]);
    let bytes = Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id()))
        .encode()
        .unwrap();
    assert_eq!(bytes, expected);
}

#[test]
fn an_intro_read_challenge_names_purpose_two() {
    let bytes = Request::Challenge(ChallengeRequest::IntroRead(intro_queue_key()))
        .encode()
        .unwrap();
    assert_eq!(&bytes[..4], &[0x1a, 0x24, 0x08, 0x02]);
}

#[test]
fn a_timestamp_refusal_is_pinned_to_envelope_field_nine() {
    let bytes = Response::TimestampRefused { node_time_ms: 5 }
        .encode()
        .unwrap();
    assert_eq!(bytes, [0x4a, 0x02, 0x08, 0x05]);
}

#[test]
fn a_registration_record_of_version_one_is_its_138_bytes_of_content() {
    let bytes = record().encode();
    assert_eq!(bytes.len(), 138);
    assert_eq!(RegistrationRecord::decode(&bytes), Ok(record()));
}

#[test]
fn a_register_request_wraps_the_same_record_bytes() {
    let inner = record().encode();
    let bytes = Request::Register(register()).encode().unwrap();
    // Envelope field 4 (141 bytes), then `record` (field 1, 138 bytes).
    assert_eq!(&bytes[..6], &[0x22, 0x8d, 0x01, 0x0a, 0x8a, 0x01]);
    assert_eq!(&bytes[6..], inner.as_slice());
}

#[test]
fn debug_forms_never_show_blob_signature_or_key_bytes() {
    let shown = [
        format!(
            "{:?}",
            Request::Put(Put {
                blob: vec![0xEE; 16],
                ..put()
            })
        ),
        format!(
            "{:?}",
            Request::Get(Get {
                auth_proof: [0xEE; 64],
                ..get()
            })
        ),
        format!(
            "{:?}",
            Request::Register(Register {
                record: RegistrationRecord {
                    signature: [0xEE; 64],
                    write_public_key: curve_key(0xEE),
                    ..record()
                },
                admission_token: Some(token()),
            })
        ),
        format!(
            "{:?}",
            Request::PutIntro(PutIntro {
                blob: vec![0xEE; 16],
                ..put_intro()
            })
        ),
        format!(
            "{:?}",
            Request::ReadIntro(ReadIntro {
                auth_proof: [0xEE; 64],
                ..read_intro()
            })
        ),
        format!(
            "{:?}",
            Response::Get {
                blobs: vec![vec![0xEE; 16]]
            }
        ),
        format!(
            "{:?}",
            Response::ReadIntro {
                blobs: vec![vec![0xEE; 16]],
                names: vec![IntroBlobName::new([0xEE; INTRO_BLOB_NAME_BYTES])],
            }
        ),
    ];
    for text in shown {
        assert!(!text.contains("238"), "{text}");
    }
}

#[test]
fn debug_of_a_put_shows_the_blob_length_and_the_timestamp() {
    let text = format!("{:?}", put());
    assert!(text.contains("blob_len: 16"), "{text}");
    assert!(text.contains("timestamp_ms: 1761300000000"), "{text}");
}

#[test]
fn ticket_and_queue_key_debug_are_truncated() {
    assert_eq!(
        format!("{:?}", IntroTicket::new([0xAB; INTRO_TICKET_BYTES])),
        "IntroTicket(abababab..)"
    );
    assert_eq!(
        format!("{:?}", IntroQueueKey::new([0xCD; INTRO_QUEUE_KEY_BYTES])),
        "IntroQueueKey(cdcdcdcd..)"
    );
}
