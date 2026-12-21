// SPDX-License-Identifier: AGPL-3.0-only
//! The facts an Identify message must hold before its record counts (ADR 0010
//! O4): a signed record, of the key of the message, of the peer of the
//! connection.

use libp2p::{PeerId, core::SignedEnvelope, identity::Keypair};

use super::{RecordRefusal, verified_peer_record};
use crate::{
    bootstrap::test_support::{envelope_of, info_of},
    identity::test_keypair,
    peer_cache::test_builders::tcp_address,
};

fn address() -> libp2p::Multiaddr {
    tcp_address([203, 0, 114, 7])
}

fn peer_of(key: &Keypair) -> PeerId {
    key.public().to_peer_id()
}

#[test]
fn a_record_of_the_peer_of_the_connection_is_returned_with_its_addresses() {
    let key = test_keypair();
    let info = info_of(&key, Some(envelope_of(&key)));

    let record = verified_peer_record(peer_of(&key), &info).unwrap();

    assert_eq!(record.peer_id(), peer_of(&key));
    assert_eq!(record.addresses(), &[address()]);
}

#[test]
fn a_message_without_a_record_is_refused_though_it_lists_addresses() {
    let key = test_keypair();
    let info = info_of(&key, None);
    assert_eq!(info.listen_addrs.len(), 1);

    assert_eq!(
        verified_peer_record(peer_of(&key), &info).unwrap_err(),
        RecordRefusal::Missing
    );
}

#[test]
fn a_record_whose_signature_was_changed_is_refused() {
    let key = test_keypair();
    let mut bytes = envelope_of(&key).into_protobuf_encoding();
    // The signature is the last field of the envelope.
    *bytes.last_mut().unwrap() ^= 1;
    let forged = SignedEnvelope::from_protobuf_encoding(&bytes).unwrap();

    assert_eq!(
        verified_peer_record(peer_of(&key), &info_of(&key, Some(forged))).unwrap_err(),
        RecordRefusal::Invalid
    );
}

#[test]
fn a_record_signed_by_another_key_is_refused() {
    let key = test_keypair();
    let other = test_keypair();
    let info = info_of(&key, Some(envelope_of(&other)));

    assert_eq!(
        verified_peer_record(peer_of(&key), &info).unwrap_err(),
        RecordRefusal::OfAnotherPeer
    );
}

#[test]
fn a_message_of_a_key_that_is_not_the_peer_of_the_connection_is_refused() {
    let connected = test_keypair();
    let sender = test_keypair();
    let info = info_of(&sender, Some(envelope_of(&sender)));

    assert_eq!(
        verified_peer_record(peer_of(&connected), &info).unwrap_err(),
        RecordRefusal::KeyIsNotThePeer
    );
}
