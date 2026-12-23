// SPDX-License-Identifier: AGPL-3.0-only
//! The payload writer (ADR 0025 section 2.8.2) and the seed slot, on payloads
//! that a real provisioning session carried, read back by the strict reader of
//! `pigeon-core` and by `pigeon-crypto`.

use pigeon_core::{
    account::seed_account_keys,
    linking::payload::{
        CORRESPONDENT_COUNT_BYTES, CarriedSender, GRANT_SENDER_BYTES, PAYLOAD_HEADER_BYTES,
        ProvisioningPayload, parse_payload,
    },
};
use pigeon_crypto::{
    account::AccountId,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};

use super::*;
use crate::linking::wire::grants::OutgoingGrant;
use crate::linking::wire::test_support::{
    Existing, NewDevice, grant, manual_clock, parse_bound, payload_of, provision,
    provision_with_correspondents,
};
use crate::profile::devices::grants::listing::StoredGrant;
use crate::test_type_probes::assert_zeroize_on_drop;

/// The three grants of the sample payload: same network-id length, so every
/// entry has the same size, in three senders.
const ENTRY_NETWORK: &[u8] = b"public";

/// The payload bytes a new device reads after a real provisioning with three
/// grants, and the nonce it carries.
fn sample() -> (Vec<u8>, [u8; LINKING_NONCE_BYTES]) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let nonce = [9_u8; LINKING_NONCE_BYTES];
    let grants = (1..=3).map(|sender| grant(sender, ENTRY_NETWORK)).collect();
    let (_sealed, bound) = provision(&existing, &new, &nonce, grants, &clock);
    let payload = payload_of(bound.frame()).to_vec();
    let node = crate::grant_node::node_for_tests(1);
    let entry =
        GRANT_SENDER_BYTES + 1 + 1 + ENTRY_NETWORK.len() + 32 + 32 + 8 + 1 + node.as_bytes().len();
    assert_eq!(
        payload.len(),
        PAYLOAD_HEADER_BYTES + 3 * entry + CORRESPONDENT_COUNT_BYTES
    );
    (payload, nonce)
}

/// No account, to compare a carried set with.
const NO_ACCOUNTS: &[[u8; 32]] = &[];

/// The account that sent the payloads of these tests: the one of the sample
/// existing device, the account of its seed's two keys that N2 verifies.
fn sender() -> AccountId {
    let seed =
        crate::test_support::seed::from_provisioning(crate::linking::wire::test_support::SEED)
            .expect("seed");
    *seed_account_keys(&seed).expect("keys").account_id()
}

/// The strict reader on `payload`, as the new device runs it for the sample
/// existing device.
fn parse(payload: &[u8]) -> Result<ProvisioningPayload<'_>, PayloadReadError> {
    parse_payload(payload, &sender())
}

#[test]
fn the_reader_returns_what_the_writer_wrote() {
    let (payload, nonce) = sample();
    let parsed = parse(&payload).expect("strict reader");
    assert_eq!(parsed.nonce(), &nonce);
    assert_eq!(parsed.total_grant_count(), 3);
    let senders: Vec<u8> = parsed
        .grants()
        .iter()
        .map(|carried| carried.sender().account_id()[0])
        .collect();
    assert_eq!(senders, vec![1, 2, 3]);
    assert!(parsed.grants().iter().all(|carried| {
        carried.grant().network_id().as_bytes() == ENTRY_NETWORK
            && carried.grant().registration_version() == 1
    }));
}

#[test]
fn the_seed_of_a_provisioning_is_the_seed_of_the_account() {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let (_sealed, mut bound) = provision(
        &existing,
        &new,
        &[9; LINKING_NONCE_BYTES],
        Vec::new(),
        &clock,
    );
    let seed = bound.take_seed().expect("canonical seed");
    let reference =
        crate::test_support::seed::from_provisioning(crate::linking::wire::test_support::SEED)
            .expect("seed");
    assert_eq!(
        seed.identity()
            .expect("identity")
            .public_key()
            .expect("key"),
        reference
            .identity()
            .expect("identity")
            .public_key()
            .expect("key")
    );
}

#[test]
fn the_payload_holds_no_seed_byte() {
    let (payload, _nonce) = sample();
    let seed = crate::linking::wire::test_support::SEED;
    assert!(
        !payload.windows(seed.len()).any(|window| window == seed),
        "the seed is in its slot outside the frame, never in the payload"
    );
}

/// A carried grant owns a private write key only through a `WriteGrant` of
/// this device, which wipes on drop: a received grant is a sealed row
/// (`StoredGrant`), so the entry holds no received key until the writer opens
/// it at its append. Naming both fields with no `..` makes a field added later
/// fail to compile until it is classified.
#[test]
fn a_carried_grant_holds_its_secret_in_a_wiped_grant() {
    const _: fn(CarriedGrant) -> OutgoingGrant = |CarriedGrant { sender: _, grant }| grant;
    // The kinds of a writer entry, each exhaustively classified: the received
    // kind of the product is a sealed row, which holds no key; `Opened` is made
    // by unit tests only (outside them its type has no value).
    const _: fn(OutgoingGrant) = |grant| {
        let (OutgoingGrant::Own(_) | OutgoingGrant::Stored(_) | OutgoingGrant::Opened(_)) = grant;
    };
    const _: fn(WriteGrant) -> OutgoingGrant = OutgoingGrant::Own;
    const _: fn(StoredGrant) -> OutgoingGrant = OutgoingGrant::Stored;
    assert_zeroize_on_drop::<WriteGrant>();
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}

/// The reader on a payload the writer made with `accounts`, through a real
/// provisioning session.
fn read_back_after_sealing(accounts: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let grants = (1..=3).map(|sender| grant(sender, ENTRY_NETWORK)).collect();
    let (_sealed, bound) = provision_with_correspondents(
        &existing,
        &new,
        &[9; LINKING_NONCE_BYTES],
        grants,
        accounts,
        &clock,
    );
    parse_bound(&bound)
        .expect("strict reader")
        .correspondents()
        .to_vec()
}

#[test]
fn a_carried_set_round_trips_in_ascending_order() {
    let (low, middle, high) = ([0x10; 32], [0x40; 32], [0xF0; 32]);
    // Given out of order: the plan sorts, so the reader sees ascending bytes.
    assert_eq!(
        read_back_after_sealing(vec![high, low, middle]),
        vec![low, middle, high]
    );
}

#[test]
fn an_empty_carried_set_is_valid() {
    let (payload, _nonce) = sample();
    assert_eq!(
        parse(&payload).expect("strict reader").correspondents(),
        NO_ACCOUNTS
    );
    assert_eq!(read_back_after_sealing(Vec::new()), Vec::<[u8; 32]>::new());
}

/// The writer sorts by the order of [`GrantSender`] and the reader by the order
/// of [`CarriedSender`]: both order the same two parts the same way.
#[test]
fn the_writer_and_the_reader_order_the_senders_alike() {
    let parts = [
        ([1_u8; 32], [9_u8; 32]),
        ([1; 32], [10; 32]),
        ([2; 32], [0; 32]),
    ];
    for (left_account, left_hash) in parts {
        for (right_account, right_hash) in parts {
            let left = CarriedSender::from_parts(left_account, left_hash);
            let right = CarriedSender::from_parts(right_account, right_hash);
            assert_eq!(
                GrantSender::from_carried(&left).cmp(&GrantSender::from_carried(&right)),
                left.cmp(&right)
            );
        }
    }
}

#[test]
fn every_refusal_of_the_reader_becomes_the_refusal_of_the_same_name_and_text() {
    let cases = [
        (
            PayloadReadError::UnknownVersion,
            PayloadError::UnknownVersion,
        ),
        (PayloadReadError::Truncated, PayloadError::Truncated),
        (PayloadReadError::TrailingBytes, PayloadError::TrailingBytes),
        (
            PayloadReadError::CountAboveTotal,
            PayloadError::CountAboveTotal,
        ),
        (PayloadReadError::NotAscending, PayloadError::NotAscending),
        (
            PayloadReadError::TooManyCorrespondents,
            PayloadError::TooManyCorrespondents,
        ),
        (
            PayloadReadError::CorrespondentsNotAscending,
            PayloadError::CorrespondentsNotAscending,
        ),
        (
            PayloadReadError::CorrespondentIsSender,
            PayloadError::CorrespondentIsSender,
        ),
        (
            PayloadReadError::Grant(WriteGrantError::Truncated),
            PayloadError::Grant(WriteGrantError::Truncated),
        ),
    ];
    for (lower, expected) in cases {
        assert_eq!(payload_error(lower), expected);
        assert_eq!(lower.to_string(), expected.to_string());
    }
}
