// SPDX-License-Identifier: AGPL-3.0-only
//! `OpenNetwork` and its answer (ADR 0038 section 2.1): the caps at, one below and
//! one above, the ids that no connection opens, and the refusal that keeps its kind.

use super::*;
use crate::directory::limits::{MAX_OPEN_NETWORK_REQUEST_BYTES, MAX_SMALL_RESPONSE_BYTES};
use crate::identity_records::{MAX_NETWORK_ID_BYTES, PUBLIC_NETWORK_ID};

const OPEN_NETWORK_TAG: u8 = 0x4a;

/// The bytes of a request with `network_id`, whatever it holds.
fn opening(network_id: Vec<u8>) -> Vec<u8> {
    request_bytes(wire::directory_request::Body::OpenNetwork(
        wire::OpenNetworkRequest { network_id },
    ))
}

fn open(length: usize) -> DirectoryRequest {
    DirectoryRequest::OpenNetwork {
        network_id: NetworkId::new(vec![0x6e; length]).unwrap(),
    }
}

#[test]
fn the_longest_network_id_fills_the_cap_exactly_and_one_byte_less_leaves_one() {
    for (length, encoded_length) in [
        (MAX_NETWORK_ID_BYTES, MAX_OPEN_NETWORK_REQUEST_BYTES),
        (MAX_NETWORK_ID_BYTES - 1, MAX_OPEN_NETWORK_REQUEST_BYTES - 1),
    ] {
        let bytes = open(length).encode().unwrap();
        assert_eq!(bytes.len(), encoded_length, "id of {length} bytes");
        assert_eq!(bytes[0], OPEN_NETWORK_TAG);
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(open(length)));
    }
    assert_eq!(MAX_OPEN_NETWORK_REQUEST_BYTES, 261);
}

#[test]
fn an_id_one_byte_over_the_longest_is_over_the_cap_and_keeps_its_kind() {
    let refused = DirectoryWireError::TooLarge {
        len: MAX_OPEN_NETWORK_REQUEST_BYTES + 1,
        max: MAX_OPEN_NETWORK_REQUEST_BYTES,
    };
    let bytes = opening(vec![0x6e; MAX_NETWORK_ID_BYTES + 1]);
    assert_eq!(DirectoryRequest::decode(&bytes), Err(refused));
    assert_eq!(
        DirectoryRequest::decode_or_unreadable(&bytes),
        Ok(DirectoryRequest::UnreadableOpenNetwork(refused))
    );
}

#[test]
fn the_shortest_network_id_is_one_byte() {
    let bytes = open(1).encode().unwrap();
    assert_eq!(DirectoryRequest::decode(&bytes), Ok(open(1)));
    let refused = DirectoryWireError::InvalidField(WireField::NetworkId);
    assert_eq!(DirectoryRequest::decode(&opening(Vec::new())), Err(refused));
}

#[test]
fn no_connection_opens_the_public_network() {
    let refused = DirectoryWireError::InvalidField(WireField::NetworkId);
    assert_eq!(PUBLIC_NETWORK_ID, b"public");
    assert_eq!(
        DirectoryRequest::decode(&opening(PUBLIC_NETWORK_ID.to_vec())),
        Err(refused)
    );
    assert_eq!(
        DirectoryRequest::OpenNetwork {
            network_id: NetworkId::public()
        }
        .encode(),
        Err(refused)
    );
    // Compared byte for byte: another spelling is another network.
    for other in [b"Public".to_vec(), b"publi".to_vec(), b"public ".to_vec()] {
        assert!(DirectoryRequest::decode(&opening(other)).is_ok());
    }
}

#[test]
fn an_open_network_that_does_not_decode_keeps_its_kind_and_is_never_sent() {
    let mut with_trailing_field = open(3).encode().unwrap();
    with_trailing_field.extend([0x50, 0x01]);
    let refusals = [
        (vec![OPEN_NETWORK_TAG], DirectoryWireError::Malformed),
        (with_trailing_field, DirectoryWireError::NotCanonical),
        (
            opening(Vec::new()),
            DirectoryWireError::InvalidField(WireField::NetworkId),
        ),
    ];
    for (bytes, error) in refusals {
        let kept = DirectoryRequest::UnreadableOpenNetwork(error);
        assert_eq!(
            DirectoryRequest::decode_or_unreadable(&bytes).as_ref(),
            Ok(&kept)
        );
        assert_eq!(kept.encode(), Err(DirectoryWireError::NotSendable));
    }
}

#[test]
fn the_answer_is_always_the_same_empty_body() {
    let bytes = DirectoryResponse::OpenNetwork.encode().unwrap();
    assert_eq!(bytes, [OPEN_NETWORK_TAG, 0]);
    assert_eq!(
        DirectoryResponse::decode(&bytes),
        Ok(DirectoryResponse::OpenNetwork)
    );
    assert_eq!(
        DirectoryResponse::decode(&[OPEN_NETWORK_TAG, 2, 0x08, 0x01]),
        Err(DirectoryWireError::NotCanonical)
    );
}

#[test]
fn an_answer_at_the_small_cap_is_read_and_one_over_it_is_refused() {
    for (length, over) in [
        (MAX_SMALL_RESPONSE_BYTES - 1, false),
        (MAX_SMALL_RESPONSE_BYTES, false),
        (MAX_SMALL_RESPONSE_BYTES + 1, true),
    ] {
        let mut input = vec![0xff; length];
        input[0] = OPEN_NETWORK_TAG;
        let too_large = matches!(
            DirectoryResponse::decode(&input),
            Err(DirectoryWireError::TooLarge { .. })
        );
        assert_eq!(too_large, over, "{length} bytes");
    }
}
