// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of the confirm bytes (module documentation table), pinned field
//! by field and by a known answer.

use super::*;
use crate::mailbox_v1::{
    INTRO_CONFIRM_DOMAIN, IntroBlobName, LINKING_CONFIRM_DOMAIN, MAILBOX_CONFIRM_DOMAIN,
    MailboxBlobDigest, limits::INTRO_QUEUE_KEY_BYTES,
};

const DOMAIN_BYTES: usize = 25;

/// The whole message that the signer of a linking confirm puts together.
fn linking_confirm_signed_bytes(
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    node_bound_confirm_fields(node_peer_id, queue, nonce, names)
        .map(|fields| [LINKING_CONFIRM_DOMAIN.as_bytes(), &fields].concat())
}

/// The whole message that the signer of an intro confirm puts together.
fn intro_confirm_signed_bytes(
    node_peer_id: &[u8],
    queue: &IntroQueueKey,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<Vec<u8>, ConfirmStatementError> {
    node_bound_confirm_fields(node_peer_id, queue, nonce, names)
        .map(|fields| [INTRO_CONFIRM_DOMAIN.as_bytes(), &fields].concat())
}

/// The whole message that the signer of a mailbox confirm puts together.
fn mailbox_confirm_signed_bytes(
    mailbox_id: &MailboxId,
    confirm_ts_ms: u64,
    digests: &MailboxBlobDigests,
) -> Vec<u8> {
    let fields = mailbox_confirm_signed_fields(mailbox_id, confirm_ts_ms, digests);
    [MAILBOX_CONFIRM_DOMAIN.as_bytes(), &fields].concat()
}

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
fn every_field_sits_at_its_offset_of_the_layout() {
    let peer_id = [0x70, 0x71, 0x72];
    let bytes = linking_confirm_signed_bytes(&peer_id, &queue(), &nonce(), &names(&[1, 2]))
        .expect("a valid statement");
    let p = peer_id.len();
    assert_eq!(&bytes[..DOMAIN_BYTES], LINKING_CONFIRM_DOMAIN.as_bytes());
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

/// Wiring: the peer id passes the length rule, whose case table is in
/// `crate::limits`.
#[test]
fn a_linking_confirm_refuses_a_peer_id_outside_the_length_rule() {
    assert_eq!(
        linking_confirm_signed_bytes(&[], &queue(), &nonce(), &names(&[1])),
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

// The mailbox confirm (ADR 0021 §2.8) and the intro confirm (ADR 0021 §2.7).

const INTRO_DOMAIN_BYTES: usize = 23;

fn digest(fill: u8) -> MailboxBlobDigest {
    MailboxBlobDigest::new([fill; MAILBOX_BLOB_DIGEST_BYTES])
}

fn digests(fills: &[u8]) -> MailboxBlobDigests {
    MailboxBlobDigests::new(fills.iter().map(|fill| digest(*fill)).collect())
        .expect("ascending digests")
}

fn confirmed_mailbox() -> MailboxId {
    MailboxId::new([0x4d; 32])
}

#[test]
fn a_known_mailbox_confirm_has_its_pinned_bytes() {
    let bytes = mailbox_confirm_signed_bytes(
        &confirmed_mailbox(),
        0x0102_0304_0506_0708,
        &digests(&[0x11, 0x22]),
    );
    let mut expected = b"pigeon.mailbox-confirm.v1".to_vec();
    expected.extend_from_slice(&[0x4d; 32]);
    expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    expected.push(0x02);
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&[0x22; 32]);
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 130);
}

#[test]
fn a_known_intro_confirm_has_its_pinned_bytes() {
    let bytes = intro_confirm_signed_bytes(&[0xAB], &queue(), &nonce(), &names(&[0xC4]))
        .expect("a valid statement");
    let mut expected = b"pigeon.intro-confirm.v1".to_vec();
    expected.extend_from_slice(&[0x01, 0xAB]);
    expected.extend_from_slice(&[0x51; 32]);
    expected.extend_from_slice(&[0x6e; 32]);
    expected.push(0x01);
    expected.extend_from_slice(&[0xC4; 32]);
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 122);
}

#[test]
fn every_mailbox_confirm_field_sits_at_its_offset_of_the_layout() {
    let bytes = mailbox_confirm_signed_bytes(&confirmed_mailbox(), 7, &digests(&[1, 2]));
    assert_eq!(&bytes[..25], MAILBOX_CONFIRM_DOMAIN.as_bytes());
    assert_eq!(&bytes[25..57], confirmed_mailbox().as_bytes());
    assert_eq!(&bytes[57..65], &7_u64.to_be_bytes());
    assert_eq!(bytes[65], 2);
    assert_eq!(&bytes[66..98], digest(1).as_bytes());
    assert_eq!(&bytes[98..130], digest(2).as_bytes());
    assert_eq!(bytes.len(), 66 + 2 * MAILBOX_BLOB_DIGEST_BYTES);
}

#[test]
fn every_intro_confirm_field_sits_at_its_offset_of_the_layout() {
    let peer_id = [0x70, 0x71, 0x72];
    let bytes = intro_confirm_signed_bytes(&peer_id, &queue(), &nonce(), &names(&[1, 2]))
        .expect("a valid statement");
    let p = peer_id.len();
    assert_eq!(
        &bytes[..INTRO_DOMAIN_BYTES],
        INTRO_CONFIRM_DOMAIN.as_bytes()
    );
    assert_eq!(bytes[23], 3);
    assert_eq!(&bytes[24..24 + p], &peer_id);
    assert_eq!(&bytes[24 + p..56 + p], queue().as_bytes());
    assert_eq!(&bytes[56 + p..88 + p], nonce().as_bytes());
    assert_eq!(bytes[88 + p], 2);
    assert_eq!(&bytes[89 + p..121 + p], name(1).as_bytes());
    assert_eq!(&bytes[121 + p..153 + p], name(2).as_bytes());
    assert_eq!(bytes.len(), 89 + p + 2 * INTRO_BLOB_NAME_BYTES);
}

#[test]
fn the_confirm_time_is_big_endian() {
    let bytes = mailbox_confirm_signed_bytes(&confirmed_mailbox(), 1, &digests(&[1]));
    assert_eq!(&bytes[57..65], &[0, 0, 0, 0, 0, 0, 0, 1]);
    let bytes = mailbox_confirm_signed_bytes(&confirmed_mailbox(), u64::MAX - 1, &digests(&[1]));
    assert_eq!(
        &bytes[57..65],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]
    );
}

#[test]
fn a_mailbox_confirm_of_64_digests_carries_the_count_64() {
    let fills: Vec<u8> = (1..=64).collect();
    let bytes = mailbox_confirm_signed_bytes(&confirmed_mailbox(), 9, &digests(&fills));
    assert_eq!(bytes[65], 64);
    assert_eq!(bytes.len(), 2114);
}

#[test]
fn a_mailbox_statement_changes_with_every_input() {
    let base = mailbox_confirm_signed_bytes(&confirmed_mailbox(), 5, &digests(&[1, 2]));
    let others = [
        mailbox_confirm_signed_bytes(&MailboxId::new([0x4e; 32]), 5, &digests(&[1, 2])),
        mailbox_confirm_signed_bytes(&confirmed_mailbox(), 6, &digests(&[1, 2])),
        mailbox_confirm_signed_bytes(&confirmed_mailbox(), 5, &digests(&[1])),
        mailbox_confirm_signed_bytes(&confirmed_mailbox(), 5, &digests(&[1, 3])),
    ];
    for other in others {
        assert_ne!(base, other);
    }
}

#[test]
fn an_intro_statement_changes_with_every_input() {
    let base = intro_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1, 2])).unwrap();
    let others = [
        intro_confirm_signed_bytes(&[2], &queue(), &nonce(), &names(&[1, 2])),
        intro_confirm_signed_bytes(
            &[1],
            &IntroQueueKey::new([0x52; INTRO_QUEUE_KEY_BYTES]),
            &nonce(),
            &names(&[1, 2]),
        ),
        intro_confirm_signed_bytes(
            &[1],
            &queue(),
            &ChallengeNonce::new([0x6f; 32]),
            &names(&[1, 2]),
        ),
        intro_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1])),
        intro_confirm_signed_bytes(&[1], &queue(), &nonce(), &names(&[1, 3])),
    ];
    for other in others {
        assert_ne!(base, other.unwrap());
    }
}

/// Wiring: the peer id passes the length rule, whose case table is in
/// `crate::limits`.
#[test]
fn an_intro_confirm_refuses_a_peer_id_outside_the_length_rule() {
    assert_eq!(
        intro_confirm_signed_bytes(&[9_u8; 256], &queue(), &nonce(), &names(&[1])),
        Err(ConfirmStatementError::NodePeerId)
    );
}

#[test]
fn an_intro_confirm_and_a_linking_confirm_of_the_same_fields_differ_only_in_the_domain() {
    let intro = intro_confirm_signed_bytes(&[0xAB, 0xCD], &queue(), &nonce(), &names(&[1, 2]))
        .expect("a valid statement");
    let linking = linking_confirm_signed_bytes(&[0xAB, 0xCD], &queue(), &nonce(), &names(&[1, 2]))
        .expect("a valid statement");
    assert_eq!(
        &intro[..INTRO_DOMAIN_BYTES],
        INTRO_CONFIRM_DOMAIN.as_bytes()
    );
    assert_eq!(&linking[..DOMAIN_BYTES], LINKING_CONFIRM_DOMAIN.as_bytes());
    assert_eq!(&intro[INTRO_DOMAIN_BYTES..], &linking[DOMAIN_BYTES..]);
    assert_ne!(intro, linking);
}
