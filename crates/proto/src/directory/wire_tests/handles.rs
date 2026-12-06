// SPDX-License-Identifier: AGPL-3.0-only
//! The three handle bodies and the page they are answered with (spec 3.6.4):
//! one round trip each, the cap of each body checked before decoding, and one
//! refusal per field rule.

use super::*;
use crate::directory::HandlePublishOutcome;
use crate::directory::handle_limits::{
    HANDLES_PER_RESPONSE, MAX_FETCH_HANDLES_RESPONSE_BYTES, MAX_HANDLE_READ_REQUEST_BYTES,
    MAX_PUBLISH_HANDLE_REQUEST_BYTES,
};
use crate::directory::limits::{ENVELOPE_FRAMING_BYTES, MAX_SMALL_RESPONSE_BYTES};
use crate::handle_entry::MAX_HANDLE_ENTRY_ENCODED;
use crate::identity_records::NetworkId;

const PUBLISH_HANDLE_TAG: u8 = 0x32;
const LOOKUP_HANDLE_TAG: u8 = 0x3a;
const SEARCH_HANDLES_TAG: u8 = 0x42;
const FETCH_HANDLES_TAG: u8 = 0x3a;

fn network() -> NetworkId {
    NetworkId::new(vec![0x6e; 255]).unwrap()
}

fn publish(record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishHandle {
        index_kind: HandleIndexKind::Name,
        network_id: network(),
        index_key: [0x11; 32],
        record,
    }
}

fn search(after_account_id: Option<[u8; 32]>) -> DirectoryRequest {
    DirectoryRequest::SearchHandles {
        network_id: network(),
        name_key: [0x22; 32],
        after_account_id,
    }
}

fn page(count: usize) -> DirectoryResponse {
    DirectoryResponse::FetchHandles {
        records: vec![vec![0x33; MAX_HANDLE_ENTRY_ENCODED]; count],
        next_after: Some(ACCOUNT),
        key_capacity: 32,
    }
}

fn publish_message() -> wire::PublishHandleRequest {
    wire::PublishHandleRequest {
        index_kind: wire::HandleIndexKind::FullHandle.into(),
        network_id: vec![1],
        index_key: vec![0x11; 32],
        record: vec![1, 2, 3],
    }
}

fn search_message() -> wire::SearchHandlesRequest {
    wire::SearchHandlesRequest {
        network_id: vec![1],
        name_key: vec![0x22; 32],
        after_account_id: Vec::new(),
    }
}

fn refused_field(
    body: wire::directory_request::Body,
) -> Result<DirectoryRequest, DirectoryWireError> {
    DirectoryRequest::decode(&request_bytes(body))
}

#[test]
fn every_handle_request_survives_encode_and_decode() {
    let requests = [
        publish(vec![9; MAX_HANDLE_ENTRY_ENCODED]),
        DirectoryRequest::LookupHandle {
            network_id: network(),
            index_key: [0x44; 32],
        },
        search(None),
        search(Some(ACCOUNT)),
    ];
    for request in requests {
        let bytes = request.encode().unwrap();
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(request));
    }
}

#[test]
fn a_handle_page_survives_encode_and_decode_with_and_without_a_cursor() {
    for response in [
        page(HANDLES_PER_RESPONSE),
        DirectoryResponse::FetchHandles {
            records: Vec::new(),
            next_after: None,
            key_capacity: 2,
        },
    ] {
        let bytes = response.encode().unwrap();
        assert!(bytes.len() <= MAX_DIRECTORY_MESSAGE_BYTES);
        assert_eq!(DirectoryResponse::decode(&bytes), Ok(response));
    }
}

#[test]
fn a_handle_body_over_its_cap_is_refused_before_decoding() {
    let caps = [
        (PUBLISH_HANDLE_TAG, MAX_PUBLISH_HANDLE_REQUEST_BYTES),
        (LOOKUP_HANDLE_TAG, MAX_HANDLE_READ_REQUEST_BYTES),
        (SEARCH_HANDLES_TAG, MAX_HANDLE_READ_REQUEST_BYTES),
    ];
    for (tag, body_cap) in caps {
        let cap = body_cap + ENVELOPE_FRAMING_BYTES;
        let mut input = vec![0xff; cap + 1];
        input[0] = tag;
        assert_eq!(
            DirectoryRequest::decode(&input),
            Err(DirectoryWireError::TooLarge {
                len: cap + 1,
                max: cap
            }),
            "tag {tag:#04x}"
        );
    }
}

#[test]
fn a_handle_page_over_its_cap_is_refused_before_decoding() {
    let cap = MAX_FETCH_HANDLES_RESPONSE_BYTES + ENVELOPE_FRAMING_BYTES;
    let mut input = vec![0xff; cap + 1];
    input[0] = FETCH_HANDLES_TAG;
    assert_eq!(
        DirectoryResponse::decode(&input),
        Err(DirectoryWireError::TooLarge {
            len: cap + 1,
            max: cap
        })
    );
}

#[test]
fn the_largest_publish_the_field_rules_allow_fits_its_cap() {
    let bytes = publish(vec![7; MAX_HANDLE_ENTRY_ENCODED]).encode().unwrap();
    assert!(bytes.len() <= MAX_PUBLISH_HANDLE_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES);
}

#[test]
fn a_record_over_the_handle_entry_cap_is_refused_on_both_sides() {
    assert_eq!(
        publish(vec![7; MAX_HANDLE_ENTRY_ENCODED + 1]).encode(),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
    let mut message = publish_message();
    message.record = vec![7; MAX_HANDLE_ENTRY_ENCODED + 1];
    assert_eq!(
        refused_field(wire::directory_request::Body::PublishHandle(message)),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
}

#[test]
fn an_index_key_that_is_not_32_bytes_is_refused() {
    for length in [31, 33] {
        let mut message = publish_message();
        message.index_key = vec![0x11; length];
        assert_eq!(
            refused_field(wire::directory_request::Body::PublishHandle(message)),
            Err(DirectoryWireError::InvalidField(WireField::IndexKey)),
            "publish, {length} bytes"
        );
        let mut message = search_message();
        message.name_key = vec![0x22; length];
        assert_eq!(
            refused_field(wire::directory_request::Body::SearchHandles(message)),
            Err(DirectoryWireError::InvalidField(WireField::IndexKey)),
            "search, {length} bytes"
        );
        let lookup = wire::LookupHandleRequest {
            network_id: vec![1],
            index_key: vec![0x44; length],
        };
        assert_eq!(
            refused_field(wire::directory_request::Body::LookupHandle(lookup)),
            Err(DirectoryWireError::InvalidField(WireField::IndexKey)),
            "lookup, {length} bytes"
        );
    }
}

#[test]
fn a_network_id_outside_one_to_255_bytes_is_refused() {
    for network_id in [Vec::new(), vec![1; 256]] {
        let mut message = publish_message();
        message.network_id = network_id.clone();
        assert_eq!(
            refused_field(wire::directory_request::Body::PublishHandle(message)),
            Err(DirectoryWireError::InvalidField(WireField::NetworkId))
        );
        let lookup = wire::LookupHandleRequest {
            network_id,
            index_key: vec![0x44; 32],
        };
        assert_eq!(
            refused_field(wire::directory_request::Body::LookupHandle(lookup)),
            Err(DirectoryWireError::InvalidField(WireField::NetworkId))
        );
    }
}

#[test]
fn an_unspecified_or_unknown_index_kind_is_refused() {
    for value in [0, 3] {
        let mut message = publish_message();
        message.index_kind = value;
        assert_eq!(
            refused_field(wire::directory_request::Body::PublishHandle(message)),
            Err(DirectoryWireError::InvalidField(WireField::HandleIndexKind)),
            "kind {value}"
        );
    }
}

#[test]
fn a_cursor_that_is_set_must_be_an_account_id() {
    for length in [1, 31, 33] {
        let mut message = search_message();
        message.after_account_id = vec![0x55; length];
        assert_eq!(
            refused_field(wire::directory_request::Body::SearchHandles(message)),
            Err(DirectoryWireError::InvalidField(WireField::AfterAccountId)),
            "{length} bytes"
        );
    }
}

#[test]
fn a_page_of_nine_records_is_refused_on_both_sides() {
    assert_eq!(
        page(HANDLES_PER_RESPONSE + 1).encode(),
        Err(DirectoryWireError::InvalidField(WireField::Records))
    );
    let message = wire::FetchHandlesResponse {
        records: vec![vec![1]; HANDLES_PER_RESPONSE + 1],
        next_after_account_id: Vec::new(),
        key_capacity: 32,
    };
    let bytes = wire::DirectoryResponse {
        body: Some(wire::directory_response::Body::FetchHandles(message)),
    }
    .encode_to_vec();
    assert_eq!(
        DirectoryResponse::decode(&bytes),
        Err(DirectoryWireError::InvalidField(WireField::Records))
    );
}

#[test]
fn a_page_cursor_that_is_not_an_account_id_is_refused() {
    let message = wire::FetchHandlesResponse {
        records: vec![vec![1]],
        next_after_account_id: vec![0x55; 31],
        key_capacity: 32,
    };
    let bytes = wire::DirectoryResponse {
        body: Some(wire::directory_response::Body::FetchHandles(message)),
    }
    .encode_to_vec();
    assert_eq!(
        DirectoryResponse::decode(&bytes),
        Err(DirectoryWireError::InvalidField(WireField::AfterAccountId))
    );
}

#[test]
fn a_page_record_over_the_handle_entry_cap_is_refused() {
    let response = DirectoryResponse::FetchHandles {
        records: vec![vec![1; MAX_HANDLE_ENTRY_ENCODED + 1]],
        next_after: None,
        key_capacity: 32,
    };
    assert_eq!(
        response.encode(),
        Err(DirectoryWireError::InvalidField(WireField::Record))
    );
}

fn answer(outcome: HandlePublishOutcome) -> DirectoryResponse {
    DirectoryResponse::PublishHandle(outcome)
}

#[test]
fn every_publish_outcome_survives_encode_and_decode() {
    use crate::directory::HandleRefusedStep as Step;
    let outcomes = [
        HandlePublishOutcome::Stored { version: 7 },
        HandlePublishOutcome::AlreadyHeld { version: 7 },
        HandlePublishOutcome::Stale { current: 9 },
        HandlePublishOutcome::KeyFull,
        HandlePublishOutcome::AccountCapReached,
        HandlePublishOutcome::ShareFull,
        HandlePublishOutcome::IdentityLimitReached,
        HandlePublishOutcome::Refused(Step::Encoding),
        HandlePublishOutcome::Refused(Step::Name),
        HandlePublishOutcome::Refused(Step::Network),
        HandlePublishOutcome::Refused(Step::Time),
        HandlePublishOutcome::Refused(Step::Keys),
        HandlePublishOutcome::Refused(Step::Account),
        HandlePublishOutcome::Refused(Step::IndexKey),
        HandlePublishOutcome::Refused(Step::Signature),
        HandlePublishOutcome::Refused(Step::NotAdmitted),
    ];
    for outcome in outcomes {
        let bytes = answer(outcome).encode().unwrap();
        assert!(bytes.len() <= MAX_SMALL_RESPONSE_BYTES);
        assert_eq!(DirectoryResponse::decode(&bytes), Ok(answer(outcome)));
    }
}

fn refused_answer(
    message: wire::PublishHandleResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    DirectoryResponse::decode(
        &wire::DirectoryResponse {
            body: Some(wire::directory_response::Body::PublishHandle(message)),
        }
        .encode_to_vec(),
    )
}

#[test]
fn a_publish_answer_with_an_unknown_result_or_a_stray_field_is_refused() {
    let stored = wire::HandlePublishResult::Stored;
    let invalid = Err(DirectoryWireError::InvalidField(WireField::HandleResult));
    for message in [
        // Unspecified and not in the closed list.
        wire::PublishHandleResponse::default(),
        wire::PublishHandleResponse {
            result: 99,
            ..Default::default()
        },
        // A version with a result that has none.
        wire::PublishHandleResponse {
            result: wire::HandlePublishResult::KeyFull.into(),
            version: 1,
            step: 0,
        },
        // A step with a result that is not a refusal.
        wire::PublishHandleResponse {
            result: stored.into(),
            version: 1,
            step: wire::HandleRefusedStep::Name.into(),
        },
        // A refusal without a step, and with a step outside the list.
        wire::PublishHandleResponse {
            result: wire::HandlePublishResult::Refused.into(),
            version: 0,
            step: 0,
        },
        wire::PublishHandleResponse {
            result: wire::HandlePublishResult::Refused.into(),
            version: 0,
            step: 99,
        },
    ] {
        assert_eq!(refused_answer(message), invalid);
    }
}

#[test]
fn the_caps_of_the_handle_bodies_are_the_sums_of_their_fields() {
    // The record, the network (255), the key (32) and four fields of 12 bytes.
    assert_eq!(MAX_PUBLISH_HANDLE_REQUEST_BYTES, 7_646 + 255 + 32 + 4 * 12);
    // The network, a key, the cursor (32) and three fields of 12 bytes.
    assert_eq!(MAX_HANDLE_READ_REQUEST_BYTES, 255 + 32 + 32 + 3 * 12);
    // Eight records with their field, the cursor and its field, the key capacity field.
    assert_eq!(
        MAX_FETCH_HANDLES_RESPONSE_BYTES,
        8 * (7_646 + 12) + 32 + 12 + 12
    );
    assert_eq!(HANDLES_PER_RESPONSE, 8);
}

#[test]
fn only_a_stored_or_an_already_held_record_is_held() {
    for (outcome, held) in [
        (HandlePublishOutcome::Stored { version: 1 }, true),
        (HandlePublishOutcome::AlreadyHeld { version: 1 }, true),
        (HandlePublishOutcome::Stale { current: 2 }, false),
        (HandlePublishOutcome::KeyFull, false),
        (HandlePublishOutcome::AccountCapReached, false),
        (HandlePublishOutcome::ShareFull, false),
        (HandlePublishOutcome::IdentityLimitReached, false),
        (
            HandlePublishOutcome::Refused(crate::directory::HandleRefusedStep::Signature),
            false,
        ),
    ] {
        assert_eq!(outcome.is_held(), held, "{outcome:?}");
    }
}

#[test]
fn a_page_with_a_key_capacity_outside_1_to_32_is_refused_on_both_sides() {
    for key_capacity in [0, 33, u32::MAX] {
        let response = DirectoryResponse::FetchHandles {
            records: Vec::new(),
            next_after: None,
            key_capacity,
        };
        assert_eq!(
            response.encode(),
            Err(DirectoryWireError::InvalidField(WireField::KeyCapacity)),
            "{key_capacity}"
        );
        let message = wire::FetchHandlesResponse {
            records: Vec::new(),
            next_after_account_id: Vec::new(),
            key_capacity,
        };
        let bytes = wire::DirectoryResponse {
            body: Some(wire::directory_response::Body::FetchHandles(message)),
        }
        .encode_to_vec();
        assert_eq!(
            DirectoryResponse::decode(&bytes),
            Err(DirectoryWireError::InvalidField(WireField::KeyCapacity)),
            "{key_capacity}"
        );
    }
    for key_capacity in [1, 32] {
        let response = DirectoryResponse::FetchHandles {
            records: Vec::new(),
            next_after: None,
            key_capacity,
        };
        assert_eq!(
            DirectoryResponse::decode(&response.encode().unwrap()),
            Ok(response)
        );
    }
}
