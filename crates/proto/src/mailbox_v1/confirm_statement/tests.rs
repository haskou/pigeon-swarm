// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of the confirm bytes (module documentation table), pinned field
//! by field and by a known answer.

use super::*;
use crate::mailbox_v1::{IntroBlobName, limits::INTRO_QUEUE_KEY_BYTES};

const DOMAIN_BYTES: usize = 25;

fn name(fill: u8) -> IntroBlobName {
    IntroBlobName::new([fill; INTRO_BLOB_NAME_BYTES])
}

fn names(fills: &[u8]) -> IntroBlobNames {
    IntroBlobNames::new(fills.iter().map(|fill| name(*fill)).collect()).expect("ascending names")
}

fn queue() -> IntroQueueKey {
    IntroQueueKey::new([0x51; INTRO_QUEUE_KEY_BYTES])
}

fn nonce() -> ChallengeNonce {
    ChallengeNonce::new([0x6e; 32])
}

#[test]
fn the_domain_is_the_registered_25_bytes() {
    assert_eq!(LINKING_CONFIRM_DOMAIN, b"pigeon.linking-confirm.v1");
    assert_eq!(LINKING_CONFIRM_DOMAIN.len(), DOMAIN_BYTES);
}

#[test]
fn every_field_sits_at_its_offset_of_the_layout() {
    let peer_id = [0x70, 0x71, 0x72];
    let bytes = linking_confirm_signed_bytes(&peer_id, &queue(), &nonce(), &names(&[1, 2]))
        .expect("a valid statement");
    let p = peer_id.len();
    assert_eq!(&bytes[..DOMAIN_BYTES], LINKING_CONFIRM_DOMAIN);
    assert_eq!(bytes[DOMAIN_BYTES], 3);
    assert_eq!(&bytes[26..26 + p], &peer_id);
    assert_eq!(&bytes[26 + p..58 + p], queue().as_bytes());
    assert_eq!(&bytes[58 + p..90 + p], nonce().as_bytes());
    assert_eq!(bytes[90 + p], 2);
    assert_eq!(&bytes[91 + p..123 + p], name(1).as_bytes());
    assert_eq!(&bytes[123 + p..155 + p], name(2).as_bytes());
    assert_eq!(bytes.len(), 91 + p + 2 * INTRO_BLOB_NAME_BYTES);
}

#[test]
fn a_known_statement_has_its_pinned_bytes() {
    let bytes = linking_confirm_signed_bytes(&[0xAB], &queue(), &nonce(), &names(&[0xC4]))
        .expect("a valid statement");
    let mut expected = b"pigeon.linking-confirm.v1".to_vec();
    expected.extend_from_slice(&[0x01, 0xAB]);
    expected.extend_from_slice(&[0x51; 32]);
    expected.extend_from_slice(&[0x6e; 32]);
    expected.push(0x01);
    expected.extend_from_slice(&[0xC4; 32]);
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 25 + 1 + 1 + 32 + 32 + 1 + 32);
}

#[test]
fn an_empty_peer_id_is_refused() {
    assert_eq!(
        linking_confirm_signed_bytes(&[], &queue(), &nonce(), &names(&[1])),
        Err(ConfirmStatementError::NodePeerId)
    );
}

#[test]
fn a_peer_id_of_255_bytes_is_accepted_and_256_is_refused() {
    let longest = [9_u8; 255];
    let bytes = linking_confirm_signed_bytes(&longest, &queue(), &nonce(), &names(&[1]))
        .expect("255 bytes fit the prefix");
    assert_eq!(bytes[DOMAIN_BYTES], 255);
    assert_eq!(
        linking_confirm_signed_bytes(&[9_u8; 256], &queue(), &nonce(), &names(&[1])),
        Err(ConfirmStatementError::NodePeerId)
    );
}

#[test]
fn a_statement_changes_with_every_input() {
    let base = linking_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1, 2])).unwrap();
    let other_peer =
        linking_confirm_signed_bytes(&[2], &queue(), &nonce(), &names(&[1, 2])).unwrap();
    let other_queue = linking_confirm_signed_bytes(
        &[1],
        &IntroQueueKey::new([0x52; INTRO_QUEUE_KEY_BYTES]),
        &nonce(),
        &names(&[1, 2]),
    )
    .unwrap();
    let other_nonce = linking_confirm_signed_bytes(
        &[1],
        &queue(),
        &ChallengeNonce::new([0x6f; 32]),
        &names(&[1, 2]),
    )
    .unwrap();
    let fewer_names = linking_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1])).unwrap();
    let other_names =
        linking_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1, 3])).unwrap();
    for other in [
        other_peer,
        other_queue,
        other_nonce,
        fewer_names,
        other_names,
    ] {
        assert_ne!(base, other);
    }
}

#[test]
fn a_statement_of_64_names_carries_the_count_64() {
    let fills: Vec<u8> = (1..=64).collect();
    let bytes = linking_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&fills)).unwrap();
    assert_eq!(bytes[91], 64);
    assert_eq!(bytes.len(), 92 + 64 * INTRO_BLOB_NAME_BYTES);
}
