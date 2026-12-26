// SPDX-License-Identifier: AGPL-3.0-only
//! The network access statement (ADR 0039 section 2.1): the fields a device signs
//! with its authentication key, after [`NETWORK_ACCESS_DOMAIN`], to prove its
//! account to a node.
//!
//! The device signs and the node rebuilds the same fields from the ends of the
//! connection, the network it opened and the request; they never travel and
//! are never parsed. The network id is the only field of a variable length, so it
//! has a one-byte length in front. A `PeerId` has one form here, the identity
//! multihash of an Ed25519 key, so it needs none.

use thiserror::Error;

use crate::challenge::ChallengeNonce;
use crate::identity_records::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ID, NetworkId,
};
use crate::signing_domain::{DeviceAuth, SigningDomain};

/// Signing domain of the network access proof, signed by the device
/// authentication key over a challenge of purpose `NETWORK_ACCESS` (ADR 0039
/// section 2.1; ADR 0001 section 2.3.1).
pub const NETWORK_ACCESS_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.network-access.v1");

/// Length of the `PeerId` of an Ed25519 key: an identity multihash.
pub const ED25519_PEER_ID_BYTES: usize = 38;

/// What the `PeerId` of an Ed25519 key starts with: identity multihash of 36
/// bytes, key type Ed25519, 32 key bytes.
const ED25519_PEER_ID_PREFIX: &[u8] = &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20];

/// Why a statement could not be built. It carries no byte of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NetworkAccessError {
    /// One of the two peer ids is not the 38-byte form of an Ed25519 key.
    #[error("a peer id must be the 38 bytes of an Ed25519 key")]
    PeerId,
    /// The device id is outside `1..=127`.
    #[error("a device id must be in 1..=127")]
    DeviceIdOutOfRange,
}

/// What the statement binds: the connection, the challenge and the device.
#[derive(Clone, Copy)]
pub struct NetworkAccessFields<'a> {
    /// The network of the connection, the public one when none was opened.
    pub network_id: &'a NetworkId,
    /// The node's end of the authenticated connection.
    pub node_peer_id: &'a [u8],
    /// The client's end of the authenticated connection.
    pub client_peer_id: &'a [u8],
    /// The challenge of the node.
    pub nonce: &'a ChallengeNonce,
    /// The account of the device.
    pub account_id: &'a [u8; ACCOUNT_ID_BYTES],
    /// The device id.
    pub device_id: u8,
    /// The device authentication public key, `0x05 || 32`.
    pub device_auth_public_key: &'a [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
}

/// The bytes a device signs after [`NETWORK_ACCESS_DOMAIN`] (and a node rebuilds)
/// for `fields`.
///
/// # Errors
///
/// [`NetworkAccessError`] for a peer id in another form or a device id outside
/// `1..=127`: refused before any byte is written.
pub fn network_access_signed_fields(
    fields: &NetworkAccessFields<'_>,
) -> Result<Vec<u8>, NetworkAccessError> {
    for peer_id in [fields.node_peer_id, fields.client_peer_id] {
        if peer_id.len() != ED25519_PEER_ID_BYTES || !peer_id.starts_with(ED25519_PEER_ID_PREFIX) {
            return Err(NetworkAccessError::PeerId);
        }
    }
    if !(1..=MAX_DEVICE_ID).contains(&fields.device_id) {
        return Err(NetworkAccessError::DeviceIdOutOfRange);
    }
    let network_id = fields.network_id.as_bytes();
    let parts: [&[u8]; 8] = [
        // 1 to 255 by the type, so the length is one byte.
        &[u8::try_from(network_id.len()).unwrap_or(u8::MAX)],
        network_id,
        fields.node_peer_id,
        fields.client_peer_id,
        fields.nonce.as_bytes(),
        fields.account_id,
        &[fields.device_id],
        fields.device_auth_public_key,
    ];
    Ok(parts.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 32] = [0xa1; 32];
    const KEY: [u8; 33] = [0x05; 33];

    fn peer(last: u8) -> Vec<u8> {
        let mut peer_id = ED25519_PEER_ID_PREFIX.to_vec();
        peer_id.resize(ED25519_PEER_ID_BYTES, last);
        peer_id
    }

    /// The whole statement, as the signer puts it together.
    fn statement(
        network_id: &[u8],
        [node, client]: [&[u8]; 2],
        device_id: u8,
    ) -> Result<Vec<u8>, NetworkAccessError> {
        let fields = network_access_signed_fields(&NetworkAccessFields {
            network_id: &NetworkId::new(network_id.to_vec()).unwrap(),
            node_peer_id: node,
            client_peer_id: client,
            nonce: &ChallengeNonce::new([0x0e; 32]),
            account_id: &ACCOUNT,
            device_id,
            device_auth_public_key: &KEY,
        })?;
        Ok([NETWORK_ACCESS_DOMAIN.as_bytes(), &fields].concat())
    }

    #[test]
    fn every_field_sits_at_its_offset_of_the_adr_layout() {
        let bytes = statement(b"public", [&peer(1), &peer(2)], 3).unwrap();
        assert_eq!(&bytes[..24], b"pigeon.network-access.v1");
        assert_eq!(bytes[24], 6);
        assert_eq!(&bytes[25..31], b"public");
        assert_eq!(&bytes[31..69], peer(1));
        assert_eq!(&bytes[69..107], peer(2));
        assert_eq!(bytes[107..139], [0x0e; 32]);
        assert_eq!(bytes[139..171], ACCOUNT);
        assert_eq!(bytes[171], 3);
        assert_eq!(bytes[172..], KEY);
        assert_eq!(bytes.len(), 205);
    }

    #[test]
    fn the_length_of_the_network_id_stands_in_front_of_it() {
        for length in [1_u8, 255] {
            let id = vec![0x6e; usize::from(length)];
            let bytes = statement(&id, [&peer(1), &peer(2)], 1).unwrap();
            assert_eq!(bytes[24], length);
            assert_eq!(bytes.len(), 199 + usize::from(length));
        }
    }

    #[test]
    fn a_peer_id_in_another_form_is_refused_at_either_end() {
        let good = peer(1);
        let mut other_key_type = good.clone();
        other_key_type[3] = 0x02;
        let mut longer = good.clone();
        longer.push(1);
        let hashed = [&[0x12, 0x20][..], &[7; 32]].concat();
        for bad in [&good[..37], &longer, &other_key_type, &hashed, &[]] {
            for ends in [[bad, &good], [&good, bad]] {
                assert_eq!(
                    statement(b"public", ends, 1),
                    Err(NetworkAccessError::PeerId)
                );
            }
        }
    }

    #[test]
    fn a_device_id_outside_1_to_127_is_refused() {
        for (device_id, taken) in [(0, false), (1, true), (127, true), (128, false)] {
            let result = statement(b"public", [&peer(1), &peer(2)], device_id);
            assert_eq!(result.is_ok(), taken, "device {device_id}");
        }
    }
}
