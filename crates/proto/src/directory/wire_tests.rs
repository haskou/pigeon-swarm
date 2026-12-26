// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the wire layer of `/pigeon/directory/0` (ADR 0014 sections
//! 2.1, 2.2, 2.5 steps 1 and 2, 2.8). No cryptography here, and none is
//! claimed: keys and signatures are fixed bytes, because this layer checks
//! sizes, lengths and canonical form only.

use prost::Message as _;

use super::limits::{
    KYBER_PREKEY_BYTES, MAX_DEVICE_BUNDLE_BYTES, MAX_DIRECTORY_MESSAGE_BYTES,
    MAX_FETCH_BUNDLE_RESPONSE_BYTES, MAX_FETCH_REQUEST_BYTES, MAX_SMALL_RESPONSE_BYTES,
};
use super::wire;
use super::*;
use crate::identity_records::{MAX_RECORD_BYTES, NetworkId};

mod bundle_cap;
mod handles;
mod one_body;
mod open_network;
mod prekey_count_ingress;
mod prove_access;
mod response_one_body;

const ACCOUNT: [u8; 32] = [0xa0; 32];

fn bundle() -> DeviceBundle {
    let mut kyber = Box::new([0x22_u8; KYBER_PREKEY_BYTES]);
    kyber[0] = 0x0A;
    DeviceBundle {
        account_id: ACCOUNT,
        device_id: 3,
        version: 7,
        registration_id: 0x3ffc,
        identity_public_key: [0x05; 33],
        device_auth_public_key: [0x06; 33],
        signed_prekey: SignedPrekey {
            id: 1,
            public_key: [0x07; 33],
            signature: [0x11; 64],
        },
        kyber_prekey: KyberPrekey {
            id: 2,
            public_key: kyber,
            signature: [0x33; 64],
        },
        signature: [0x44; 64],
    }
}

fn one_time_prekey(id: u32) -> OneTimePrekey {
    OneTimePrekey {
        id,
        public_key: [0x05; 33],
    }
}

fn batch(count: u32) -> PrekeyBatch {
    PrekeyBatch {
        account_id: ACCOUNT,
        device_id: 3,
        sequence: 9,
        one_time_prekeys: (1..=count).map(one_time_prekey).collect(),
        signature: [0x55; 64],
    }
}

fn every_request() -> Vec<DirectoryRequest> {
    vec![
        DirectoryRequest::PublishRecord {
            kind: RecordKind::IdentityDoc,
            record: vec![1, 2, 3],
        },
        DirectoryRequest::FetchRecord {
            kind: RecordKind::Profile,
            account_id: ACCOUNT,
        },
        DirectoryRequest::PublishBundle(Box::new(bundle())),
        DirectoryRequest::PublishPrekeys(Box::new(batch(100))),
        DirectoryRequest::FetchBundle {
            account_id: ACCOUNT,
            device_id: 127,
        },
        DirectoryRequest::PublishHandle {
            index_kind: HandleIndexKind::FullHandle,
            index_key: [0x66; 32],
            record: vec![1, 2, 3],
        },
        DirectoryRequest::LookupHandle {
            index_key: [0x66; 32],
        },
        DirectoryRequest::SearchHandles {
            name_key: [0x77; 32],
            after_account_id: None,
        },
        DirectoryRequest::OpenNetwork {
            network_id: NetworkId::new(vec![1, 2, 3]).unwrap(),
        },
        DirectoryRequest::ProveAccess(Box::new(prove_access::proof())),
    ]
}

fn every_response() -> Vec<DirectoryResponse> {
    vec![
        DirectoryResponse::PublishRecord { version: 4 },
        DirectoryResponse::FetchRecord {
            record: vec![9; 100],
        },
        DirectoryResponse::PublishBundle { version: 7 },
        DirectoryResponse::PublishPrekeys {
            stored: 90,
            rejected: 10,
        },
        DirectoryResponse::FetchBundle {
            bundle: Box::new(bundle()),
            one_time_prekey: Some(one_time_prekey(5)),
        },
        DirectoryResponse::FetchBundle {
            bundle: Box::new(bundle()),
            one_time_prekey: None,
        },
        DirectoryResponse::FetchHandles {
            records: vec![vec![1, 2, 3], vec![4; 100]],
            next_after: Some(ACCOUNT),
            key_capacity: 8,
        },
        DirectoryResponse::PublishHandle(HandlePublishOutcome::Stored { version: 3 }),
        DirectoryResponse::OpenNetwork,
        DirectoryResponse::ProveAccess {
            networks: vec![NetworkId::new(vec![1, 2, 3]).unwrap(), NetworkId::public()],
            incomplete: true,
        },
        DirectoryResponse::error(ErrorCode::NotFound),
        DirectoryResponse::stale(12),
    ]
}

fn request_bytes(body: wire::directory_request::Body) -> Vec<u8> {
    wire::DirectoryRequest { body: Some(body) }.encode_to_vec()
}

fn fetch_bundle_bytes(device_id: u32, account: &[u8]) -> Vec<u8> {
    request_bytes(wire::directory_request::Body::FetchBundle(
        wire::FetchBundleRequest {
            account_id: account.to_vec(),
            device_id,
        },
    ))
}

// Round trips.

#[test]
fn every_request_survives_encode_and_decode() {
    for request in every_request() {
        let bytes = request.encode().unwrap();
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(request));
    }
}

#[test]
fn every_response_survives_encode_and_decode() {
    for response in every_response() {
        let bytes = response.encode().unwrap();
        assert_eq!(DirectoryResponse::decode(&bytes), Ok(response));
    }
}

#[test]
fn the_protocol_id_is_the_one_of_the_adr() {
    assert_eq!(PROTOCOL_NAME, "/pigeon/directory/0");
}

#[test]
fn the_protocol_version_is_the_last_segment_of_the_protocol_id() {
    let last = PROTOCOL_NAME.rsplit('/').next();
    assert_eq!(last, Some(PROTOCOL_VERSION.to_string().as_str()));
    assert_eq!(PROTOCOL_VERSION, 0);
}

// Size first (section 2.5 step 1, section 2.8).

#[test]
fn a_request_over_the_stream_cap_is_refused_before_decoding() {
    // Not protobuf at all: a decoder that ran first would say `Malformed`.
    let input = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES + 1];
    assert_eq!(
        DirectoryRequest::decode(&input),
        Err(DirectoryWireError::TooLarge {
            len: MAX_DIRECTORY_MESSAGE_BYTES + 1,
            max: MAX_DIRECTORY_MESSAGE_BYTES,
        })
    );
}

#[test]
fn a_fetch_request_over_its_own_cap_is_refused_before_decoding() {
    for tag in [0x12_u8, 0x2a] {
        let mut input = vec![0xff; MAX_FETCH_REQUEST_BYTES + 1];
        input[0] = tag;
        assert_eq!(
            DirectoryRequest::decode(&input),
            Err(DirectoryWireError::TooLarge {
                len: MAX_FETCH_REQUEST_BYTES + 1,
                max: MAX_FETCH_REQUEST_BYTES,
            }),
            "tag {tag:#04x}"
        );
    }
}

#[test]
fn a_bundle_request_over_its_cap_is_refused_before_decoding() {
    let mut input = vec![0xff; MAX_DEVICE_BUNDLE_BYTES + 17];
    input[0] = 0x1a;
    assert_eq!(
        DirectoryRequest::decode(&input),
        Err(DirectoryWireError::TooLarge {
            len: MAX_DEVICE_BUNDLE_BYTES + 17,
            max: MAX_DEVICE_BUNDLE_BYTES + 16,
        })
    );
}

#[test]
fn a_prekey_request_over_its_cap_is_refused_before_decoding() {
    let mut input = vec![0xff; 8192 + 17];
    input[0] = 0x22;
    assert_eq!(
        DirectoryRequest::decode(&input),
        Err(DirectoryWireError::TooLarge {
            len: 8192 + 17,
            max: 8192 + 16,
        })
    );
}

#[test]
fn a_small_response_over_its_cap_is_refused_before_decoding() {
    for tag in [0x0a_u8, 0x1a, 0x22, 0x32] {
        let mut input = vec![0xff; MAX_SMALL_RESPONSE_BYTES + 1];
        input[0] = tag;
        assert_eq!(
            DirectoryResponse::decode(&input),
            Err(DirectoryWireError::TooLarge {
                len: MAX_SMALL_RESPONSE_BYTES + 1,
                max: MAX_SMALL_RESPONSE_BYTES,
            }),
            "tag {tag:#04x}"
        );
    }
}

#[test]
fn a_bundle_response_over_its_cap_is_refused_before_decoding() {
    let mut input = vec![0xff; MAX_FETCH_BUNDLE_RESPONSE_BYTES + 1];
    input[0] = 0x2a;
    assert_eq!(
        DirectoryResponse::decode(&input),
        Err(DirectoryWireError::TooLarge {
            len: MAX_FETCH_BUNDLE_RESPONSE_BYTES + 1,
            max: MAX_FETCH_BUNDLE_RESPONSE_BYTES,
        })
    );
}

#[test]
fn an_empty_message_and_an_unknown_first_byte_have_no_body() {
    assert_eq!(
        DirectoryRequest::decode(&[]),
        Err(DirectoryWireError::UnknownBody)
    );
    assert_eq!(
        DirectoryRequest::decode(&[0x62, 0x00]),
        Err(DirectoryWireError::UnknownBody)
    );
    assert_eq!(
        DirectoryResponse::decode(&[]),
        Err(DirectoryWireError::UnknownBody)
    );
}

#[test]
fn the_record_field_of_a_publish_is_cut_at_its_cap() {
    let at_cap = DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: vec![7; MAX_RECORD_BYTES],
    };
    let bytes = at_cap.encode().unwrap();
    assert!(bytes.len() <= MAX_DIRECTORY_MESSAGE_BYTES);
    assert_eq!(DirectoryRequest::decode(&bytes), Ok(at_cap));

    let over = request_bytes(wire::directory_request::Body::PublishRecord(
        wire::PublishRecordRequest {
            kind: wire::RecordKind::DeviceList.into(),
            record: vec![7; MAX_RECORD_BYTES + 1],
        },
    ));
    assert_eq!(
        DirectoryRequest::decode(&over),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
    let sent = DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: vec![7; MAX_RECORD_BYTES + 1],
    };
    assert_eq!(
        sent.encode(),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
}

#[test]
fn a_fetched_record_over_its_cap_is_not_sent_or_accepted() {
    let response = DirectoryResponse::FetchRecord {
        record: vec![1; MAX_RECORD_BYTES + 1],
    };
    assert_eq!(
        response.encode(),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
}

#[test]
fn a_fetched_record_over_its_cap_from_a_node_is_refused() {
    // 65 521 bytes still fit the stream cap of a `FetchRecord` response, so
    // only the field check of the decoder stops it.
    let over = MAX_RECORD_BYTES + 1;
    let bytes = wire::DirectoryResponse {
        body: Some(wire::directory_response::Body::FetchRecord(
            wire::FetchRecordResponse {
                record: vec![1; over],
            },
        )),
    }
    .encode_to_vec();
    assert!(bytes.len() <= response_cap(bytes[0]).unwrap());
    assert_eq!(
        DirectoryResponse::decode(&bytes),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
}

// Structure (section 2.5 step 2).

#[test]
fn bytes_that_are_not_protobuf_are_malformed() {
    // A tag of the protocol, a length that runs past the end.
    assert_eq!(
        DirectoryRequest::decode(&[0x2a, 0x7f, 0x01]),
        Err(DirectoryWireError::Malformed)
    );
}

#[test]
fn a_request_with_a_trailing_unknown_field_is_not_canonical() {
    let mut bytes = fetch_bundle_bytes(3, &ACCOUNT);
    bytes.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(
        DirectoryRequest::decode(&bytes),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn a_response_with_a_trailing_unknown_field_is_not_canonical() {
    let mut bytes = DirectoryResponse::PublishRecord { version: 1 }
        .encode()
        .unwrap();
    bytes.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(
        DirectoryResponse::decode(&bytes),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn a_device_id_outside_one_to_127_is_refused_as_received() {
    // 257 would wrap to 1 if it were narrowed first.
    for device_id in [0_u32, 128, 256, 257, u32::MAX] {
        assert_eq!(
            DirectoryRequest::decode(&fetch_bundle_bytes(device_id, &ACCOUNT)),
            Err(DirectoryWireError::InvalidField(WireField::DeviceId)),
            "device id {device_id}"
        );
    }
    for device_id in [1_u32, 127] {
        assert!(DirectoryRequest::decode(&fetch_bundle_bytes(device_id, &ACCOUNT)).is_ok());
    }
}

#[test]
fn an_account_id_of_the_wrong_length_is_refused() {
    for length in [0_usize, 31, 33] {
        assert_eq!(
            DirectoryRequest::decode(&fetch_bundle_bytes(3, &vec![1; length])),
            Err(DirectoryWireError::InvalidField(WireField::AccountId)),
            "length {length}"
        );
    }
}

#[test]
fn a_record_kind_outside_the_closed_list_is_refused() {
    for kind in [0, 4, 99, -1] {
        let bytes = request_bytes(wire::directory_request::Body::FetchRecord(
            wire::FetchRecordRequest {
                kind,
                account_id: ACCOUNT.to_vec(),
            },
        ));
        assert_eq!(
            DirectoryRequest::decode(&bytes),
            Err(DirectoryWireError::InvalidField(WireField::RecordKind)),
            "kind {kind}"
        );
    }
}

#[test]
fn a_bundle_request_without_a_bundle_has_no_body() {
    let bytes = request_bytes(wire::directory_request::Body::PublishBundle(
        wire::PublishBundleRequest { bundle: None },
    ));
    assert_eq!(
        DirectoryRequest::decode(&bytes),
        Err(DirectoryWireError::UnknownBody)
    );
}

#[test]
fn a_bundle_with_a_device_id_outside_the_range_is_refused_by_the_bundle_rules() {
    let mut wire_bundle = bundle().to_wire().unwrap();
    wire_bundle.device_id = 257;
    let bytes = request_bytes(wire::directory_request::Body::PublishBundle(
        wire::PublishBundleRequest {
            bundle: Some(wire_bundle),
        },
    ));
    assert!(matches!(
        DirectoryRequest::decode(&bytes),
        Err(DirectoryWireError::Content(_))
    ));
}

#[test]
fn a_batch_over_a_hundred_keys_is_refused_by_the_batch_rules() {
    let mut message = batch(100).to_wire().unwrap();
    message
        .one_time_prekeys
        .push(one_time_prekey(101).to_wire());
    let bytes = request_bytes(wire::directory_request::Body::PublishPrekeys(message));
    assert!(matches!(
        DirectoryRequest::decode(&bytes),
        Err(DirectoryWireError::Content(_))
    ));
}

// The unreadable request that is still answered.

#[test]
fn an_unreadable_request_is_kept_so_that_it_can_be_answered() {
    let request = DirectoryRequest::decode_or_unreadable(&[0x2a, 0x7f, 0x01]).unwrap();
    assert_eq!(
        request,
        DirectoryRequest::Unreadable(DirectoryWireError::Malformed)
    );
}

#[test]
fn an_oversized_request_is_never_kept_as_unreadable() {
    let input = vec![0xff; MAX_DIRECTORY_MESSAGE_BYTES + 1];
    assert!(matches!(
        DirectoryRequest::decode_or_unreadable(&input),
        Err(DirectoryWireError::TooLarge { .. })
    ));
}

#[test]
fn an_unreadable_request_is_never_sent() {
    assert_eq!(
        DirectoryRequest::Unreadable(DirectoryWireError::Malformed).encode(),
        Err(DirectoryWireError::NotSendable)
    );
}

// The error response (section 2.2).

#[test]
fn current_travels_only_with_stale() {
    let with_current = |code: ErrorCode, current: u64| {
        DirectoryResponse::decode(
            &wire::DirectoryResponse {
                body: Some(wire::directory_response::Body::Error(wire::ErrorResponse {
                    code: code.into(),
                    current,
                })),
            }
            .encode_to_vec(),
        )
    };
    assert_eq!(
        with_current(ErrorCode::Stale, 5),
        Ok(DirectoryResponse::stale(5))
    );
    assert_eq!(
        with_current(ErrorCode::Conflict, 5),
        Err(DirectoryWireError::InvalidField(WireField::Current))
    );
    assert_eq!(
        with_current(ErrorCode::Conflict, 0),
        Ok(DirectoryResponse::error(ErrorCode::Conflict))
    );
}

#[test]
fn an_error_response_is_not_built_with_a_current_it_may_not_carry() {
    assert_eq!(
        DirectoryResponse::Error {
            code: ErrorCode::Conflict,
            current: Some(1)
        }
        .encode(),
        Err(DirectoryWireError::InvalidField(WireField::Current))
    );
    assert_eq!(
        DirectoryResponse::Error {
            code: ErrorCode::Stale,
            current: None
        }
        .encode(),
        Err(DirectoryWireError::InvalidField(WireField::Current))
    );
}

fn error_response_bytes(code: i32) -> Vec<u8> {
    wire::DirectoryResponse {
        body: Some(wire::directory_response::Body::Error(wire::ErrorResponse {
            code,
            current: 0,
        })),
    }
    .encode_to_vec()
}

#[test]
fn a_code_this_version_does_not_know_is_refused() {
    for code in [99, 64, i32::MAX, -1] {
        assert_eq!(
            DirectoryResponse::decode(&error_response_bytes(code)),
            Err(DirectoryWireError::InvalidField(WireField::ErrorCode)),
            "code {code}"
        );
    }
}

#[test]
fn every_known_error_code_re_encodes_to_its_bytes() {
    let known: Vec<i32> = (0..64)
        .filter(|value| ErrorCode::try_from(*value).is_ok())
        .collect();
    assert_eq!(known, (0..=10).collect::<Vec<i32>>());
    for code in known {
        let bytes = error_response_bytes(code);
        let response = DirectoryResponse::decode(&bytes).unwrap();
        assert_eq!(response.encode().as_deref(), Ok(bytes.as_slice()), "{code}");
    }
}

#[test]
fn code_10_network_not_listed_round_trips() {
    assert_eq!(i32::from(ErrorCode::NetworkNotListed), 10);
    let response = DirectoryResponse::error(ErrorCode::NetworkNotListed);
    let bytes = response.encode().unwrap();
    assert_eq!(DirectoryResponse::decode(&bytes), Ok(response));
}

#[test]
fn a_reader_that_does_not_know_a_code_refuses_it() {
    // What a build from before code 10 does with 10: the first value past the
    // last one it knows. A new code ships with the nodes that send it (spec
    // section 3.8.4), so the old reader refuses it instead of renaming it.
    let first_unknown = i32::from(ErrorCode::NetworkNotListed) + 1;
    assert_eq!(
        DirectoryResponse::decode(&error_response_bytes(first_unknown)),
        Err(DirectoryWireError::InvalidField(WireField::ErrorCode))
    );
}

#[test]
fn every_error_code_of_the_adr_fits_the_small_response_cap() {
    for code in [
        ErrorCode::Invalid,
        ErrorCode::Stale,
        ErrorCode::Conflict,
        ErrorCode::UnknownAccount,
        ErrorCode::DeviceNotActive,
        ErrorCode::NotFound,
        ErrorCode::QuotaExceeded,
        ErrorCode::RegistrationClosed,
        ErrorCode::Internal,
        ErrorCode::NetworkNotListed,
    ] {
        let response = if code == ErrorCode::Stale {
            DirectoryResponse::stale(u64::MAX)
        } else {
            DirectoryResponse::error(code)
        };
        let bytes = response.encode().unwrap();
        assert!(bytes.len() <= MAX_SMALL_RESPONSE_BYTES);
    }
}
