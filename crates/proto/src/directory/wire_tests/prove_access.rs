// SPDX-License-Identifier: AGPL-3.0-only
//! `ProveAccess` and its answer (ADR 0039 section 2.1): the caps, one length for each
//! field, and one encoding for each list.

use super::*;
use crate::challenge::ChallengeNonce;
use crate::directory::limits::{MAX_PROVE_ACCESS_REQUEST_BYTES, MAX_PROVE_ACCESS_RESPONSE_BYTES};
use crate::directory::{MAX_ACCESS_NETWORKS, ProveAccess};
use crate::identity_records::{MAX_NETWORK_ID_BYTES, MAX_NETWORKS};

const PROVE_ACCESS_TAG: u8 = 0x52;

pub(super) fn proof() -> ProveAccess {
    ProveAccess {
        account_id: ACCOUNT,
        device_id: 3,
        device_auth_public_key: [0x05; 33],
        nonce: ChallengeNonce::new([0x0e; 32]),
        signature: [0x44; 64],
    }
}

fn message() -> wire::ProveAccessRequest {
    proof().to_wire()
}

fn decoded(message: wire::ProveAccessRequest) -> Result<DirectoryRequest, DirectoryWireError> {
    let bytes = request_bytes(wire::directory_request::Body::ProveAccess(message));
    DirectoryRequest::decode(&bytes)
}

fn answer(network_ids: Vec<Vec<u8>>, incomplete: bool) -> Vec<u8> {
    wire::DirectoryResponse {
        body: Some(wire::directory_response::Body::ProveAccess(
            wire::ProveAccessResponse {
                network_ids,
                incomplete,
            },
        )),
    }
    .encode_to_vec()
}

/// `count` ids of `length` bytes, ascending.
fn ids(count: usize, length: usize) -> Vec<NetworkId> {
    (0..count)
        .map(|number| {
            let mut id = vec![b'a'; length];
            id[0] = u8::try_from(number).unwrap();
            NetworkId::new(id).unwrap()
        })
        .collect()
}

#[test]
fn every_request_fills_its_cap_and_one_byte_more_is_refused_for_its_size() {
    for device_id in [1, 127] {
        let request = DirectoryRequest::ProveAccess(Box::new(ProveAccess {
            device_id,
            ..proof()
        }));
        let bytes = request.encode().unwrap();
        assert_eq!(bytes.len(), 174);
        assert_eq!(bytes[0], PROVE_ACCESS_TAG);
        assert_eq!(DirectoryRequest::decode(&bytes), Ok(request));
    }
    let mut longer = vec![0xff; MAX_PROVE_ACCESS_REQUEST_BYTES + 1];
    longer[0] = PROVE_ACCESS_TAG;
    assert_eq!(
        DirectoryRequest::decode(&longer),
        Err(DirectoryWireError::TooLarge { len: 175, max: 174 })
    );
}

#[test]
fn a_field_of_another_length_is_refused_by_its_name() {
    type Field = fn(&mut wire::ProveAccessRequest) -> &mut Vec<u8>;
    let fields: [(Field, WireField); 4] = [
        (|message| &mut message.account_id, WireField::AccountId),
        (
            |message| &mut message.device_auth_public_key,
            WireField::DeviceAuthPublicKey,
        ),
        (|message| &mut message.nonce, WireField::Nonce),
        (|message| &mut message.signature, WireField::Signature),
    ];
    for (field, name) in fields {
        let mut shorter = message();
        field(&mut shorter).pop();
        assert_eq!(
            decoded(shorter),
            Err(DirectoryWireError::InvalidField(name)),
            "{name:?} one byte short"
        );
        // One byte longer in one field and one byte shorter in another keeps the size.
        let mut longer = message();
        field(&mut longer).push(1);
        let other: Field = if name == WireField::AccountId {
            |message| &mut message.signature
        } else {
            |message| &mut message.account_id
        };
        other(&mut longer).pop();
        assert!(
            matches!(decoded(longer), Err(DirectoryWireError::InvalidField(_))),
            "{name:?} one byte long"
        );
    }
}

#[test]
fn a_device_id_outside_1_to_127_is_refused_as_received() {
    for device_id in [0, 128, 257] {
        let mut outside = message();
        outside.device_id = device_id;
        // A larger id takes one byte more on the wire than the cap has room for.
        assert!(
            matches!(
                decoded(outside),
                Err(DirectoryWireError::InvalidField(WireField::DeviceId)
                    | DirectoryWireError::TooLarge { .. })
            ),
            "device {device_id}"
        );
    }
}

#[test]
fn the_longest_answer_fills_its_cap() {
    let mut networks = ids(MAX_NETWORKS, MAX_NETWORK_ID_BYTES);
    networks.push(NetworkId::public());
    networks.sort();
    let longest = DirectoryResponse::ProveAccess {
        networks,
        incomplete: true,
    };
    let bytes = longest.encode().unwrap();
    assert_eq!(bytes.len(), MAX_PROVE_ACCESS_RESPONSE_BYTES);
    assert_eq!(bytes[0], PROVE_ACCESS_TAG);
    assert_eq!(DirectoryResponse::decode(&bytes), Ok(longest));

    let mut longer = vec![0xff; MAX_PROVE_ACCESS_RESPONSE_BYTES + 1];
    longer[0] = PROVE_ACCESS_TAG;
    assert_eq!(
        DirectoryResponse::decode(&longer),
        Err(DirectoryWireError::TooLarge {
            len: 16_527,
            max: 16_526
        })
    );
}

#[test]
fn an_answer_names_at_most_65_networks() {
    for (count, taken) in [
        (MAX_ACCESS_NETWORKS, true),
        (MAX_ACCESS_NETWORKS + 1, false),
    ] {
        let networks = ids(count, 2);
        let raw = networks.iter().map(|id| id.as_bytes().to_vec()).collect();
        let answered = DirectoryResponse::ProveAccess {
            networks,
            incomplete: false,
        };
        let decoded = DirectoryResponse::decode(&answer(raw, false));
        assert_eq!(answered.encode().is_ok(), taken, "{count} sent");
        assert_eq!(decoded.is_ok(), taken, "{count} received");
    }
    assert_eq!(MAX_ACCESS_NETWORKS, 65);
}

#[test]
fn a_list_that_is_not_strictly_ascending_is_neither_sent_nor_read() {
    let refused = DirectoryWireError::InvalidField(WireField::NetworkIds);
    for list in [[b"b", b"a"], [b"a", b"a"]] {
        let raw: Vec<Vec<u8>> = list.iter().map(|id| id.to_vec()).collect();
        let networks = raw
            .iter()
            .map(|id| NetworkId::new(id.clone()).unwrap())
            .collect();
        let answered = DirectoryResponse::ProveAccess {
            networks,
            incomplete: false,
        };
        assert_eq!(answered.encode(), Err(refused));
        assert_eq!(DirectoryResponse::decode(&answer(raw, false)), Err(refused));
    }
}

#[test]
fn an_id_of_no_byte_or_of_256_is_refused() {
    for length in [0, MAX_NETWORK_ID_BYTES + 1] {
        assert_eq!(
            DirectoryResponse::decode(&answer(vec![vec![1; length]], false)),
            Err(DirectoryWireError::InvalidField(WireField::NetworkIds)),
            "{length} bytes"
        );
    }
}

#[test]
fn the_mark_takes_no_byte_when_it_is_not_set() {
    let of = |incomplete| DirectoryResponse::ProveAccess {
        networks: Vec::new(),
        incomplete,
    };
    assert_eq!(of(false).encode().unwrap(), [PROVE_ACCESS_TAG, 0]);
    assert_eq!(of(true).encode().unwrap(), [PROVE_ACCESS_TAG, 2, 0x10, 1]);
    for not_canonical in [
        vec![PROVE_ACCESS_TAG, 2, 0x10, 0],
        vec![PROVE_ACCESS_TAG, 2, 0x10, 2],
    ] {
        assert_eq!(
            DirectoryResponse::decode(&not_canonical),
            Err(DirectoryWireError::NotCanonical)
        );
    }
}

#[test]
fn a_log_line_of_a_proof_names_no_account_and_no_key() {
    let text = format!("{:?}", DirectoryRequest::ProveAccess(Box::new(proof())));
    assert_eq!(
        text,
        "ProveAccess(ProveAccess { device_id: 3, nonce: ChallengeNonce(0e0e0e0e..), .. })"
    );
}
