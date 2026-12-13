// SPDX-License-Identifier: AGPL-3.0-only
//! The bundle, message and fingerprint wrappers against a real session: a
//! bundle reads back field by field, a message parses back to its own bytes
//! and names its kind and keys, and the safety number is the same from both
//! sides and changes with either key.

use crate::bundle::{self, BundleParts};
use crate::curve::CurvePublicKey;
use crate::decrypt;
use crate::error::KeysError;
use crate::fingerprint::{self, Participant};
use crate::message::{CiphertextKind, SignalCiphertext, SignalPreKeyMessage};
use crate::session_cipher;
use crate::session_pair::{first_message, identity, now, pair};
use pigeon_crypto_primitives::random::AbortingRng;

fn side<'a>(key: &'a CurvePublicKey, account_id: &'a [u8; 32]) -> Participant<'a> {
    Participant { key, account_id }
}

fn round_trip(parts: &BundleParts) -> BundleParts {
    bundle::read(&bundle::build(parts).expect("built")).expect("read")
}

#[test]
fn a_bundle_reads_back_every_field_with_and_without_a_one_time_prekey() {
    let mut parts = pair().bundle;
    assert!(bundle::build(&parts).expect("built").has_one_time_prekey());
    assert_eq!(round_trip(&parts), parts);
    parts.one_time = None;
    assert!(!bundle::build(&parts).expect("built").has_one_time_prekey());
    assert_eq!(round_trip(&parts), parts);
}

#[test]
fn a_first_message_parses_back_to_its_bytes_and_names_its_keys() {
    let mut pair = pair();
    let first = first_message(&mut pair, b"hello");
    assert_eq!(first.kind(), Some(CiphertextKind::SessionStart));
    assert!(first.starts_session());
    let parsed =
        SignalCiphertext::parse(CiphertextKind::SessionStart, first.body()).expect("parses");
    assert_eq!(parsed.body(), first.body());
    assert_eq!(parsed.kind(), Some(CiphertextKind::SessionStart));
    let base_key = first
        .session_starting_base_key()
        .expect("a first message")
        .expect("canonical");
    let message = SignalPreKeyMessage::of(parsed).expect("a first message");
    assert_eq!(message.pre_key_id(), Some(3));
    assert_eq!(message.registration_id(), 11);
    assert_eq!(message.base_key(), Ok(base_key));
    assert_eq!(message.wire_base_key(), base_key.as_bytes().to_vec());
    let alice = pair.alice.identity.local_public_key().expect("reads");
    assert_eq!(message.identity_key(), Ok(alice));
}

#[test]
fn a_ratchet_message_is_no_first_message_and_bad_bytes_parse_as_neither_kind() {
    let mut pair = pair();
    let first = first_message(&mut pair, b"one");
    decrypt::decrypt(&first, &mut pair.bob.stores()).expect("opens");
    let reply = session_cipher::encrypt(b"two", &mut pair.bob.stores(), now()).expect("sealed");
    assert_eq!(reply.kind(), Some(CiphertextKind::Ratchet));
    assert!(!reply.starts_session());
    assert!(reply.session_starting_base_key().is_none());
    let parsed = SignalCiphertext::parse(CiphertextKind::Ratchet, reply.body()).expect("parses");
    assert_eq!(parsed.body(), reply.body());
    assert!(SignalPreKeyMessage::of(parsed).is_none());
    for kind in [CiphertextKind::Ratchet, CiphertextKind::SessionStart] {
        assert_eq!(
            SignalCiphertext::parse(kind, b"not a message").err(),
            Some(KeysError::MalformedMessage)
        );
    }
}

#[test]
fn the_safety_number_has_sixty_digits_reads_the_same_from_both_sides_and_follows_each_key() {
    let mut rng = AbortingRng;
    let (local_key, _) = identity(&mut rng);
    let (remote_key, _) = identity(&mut rng);
    let (other_key, _) = identity(&mut rng);
    let (local_id, remote_id) = ([1_u8; 32], [2_u8; 32]);
    let number = |local: &Participant<'_>, remote: &Participant<'_>| {
        fingerprint::display_string(2, 5200, local, remote).expect("computed")
    };
    let (local, remote) = (side(&local_key, &local_id), side(&remote_key, &remote_id));
    let display = number(&local, &remote);
    assert_eq!(display.len(), 60);
    assert!(display.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(number(&remote, &local), display);
    assert_ne!(number(&local, &side(&other_key, &remote_id)), display);
    assert_ne!(number(&side(&other_key, &local_id), &remote), display);
    assert_ne!(number(&local, &side(&remote_key, &local_id)), display);
}
