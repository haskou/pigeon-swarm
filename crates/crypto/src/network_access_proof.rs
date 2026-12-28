// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of an account on one connection (ADR 0039 section 2.1): the one signer
//! and the one verifier of `pigeon.network-access.v1`.
//!
//! A device signs, with its authentication key and never with the identity key,
//! [`NETWORK_ACCESS_DOMAIN`] and [`network_access_signed_fields`]: the network and
//! the two ends of the connection, the challenge of the node, and the account, the
//! device id and the key that it claims. The node rebuilds the statement from the
//! ends that it authenticated, so a proof is worth nothing at another node, on
//! another connection or in another network.
//!
//! The key is the one that the request carries: a known account and an unknown one
//! cost the same check. A proof says that the holder of this key made it, and nothing
//! about the account: whether the key is an active device of the account is the
//! membership check of the node.

use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::ProveAccess;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::network_access::{
    NETWORK_ACCESS_DOMAIN, NetworkAccessError, NetworkAccessFields, network_access_signed_fields,
};
use thiserror::Error;

use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, SIGNATURE_LEN};

const _: () = assert!(NETWORK_ACCESS_DOMAIN.as_bytes().len() == 24);

/// Why a proof could not be made, or was refused. It carries no byte of a key, a
/// signature, a nonce or an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NetworkAccessProofError {
    /// There is no statement for these values.
    #[error("the network access statement cannot be built")]
    Statement(#[from] NetworkAccessError),
    /// The device key of the request is not in canonical form.
    #[error("the device key of the proof is not canonical")]
    KeyNotCanonical,
    /// The signature has a scalar `s >= L`, or does not verify.
    #[error("the proof signature is not valid")]
    InvalidSignature,
    /// Signing refused, or the fresh signature did not verify.
    #[error("internal error while building a network access proof")]
    Internal,
}

/// The connection that a proof is for, as both of its ends know it. Neither end takes
/// a value from a message.
#[derive(Clone, Copy)]
pub struct AccessConnection<'a> {
    /// The network that the connection opened, or the public one.
    pub network_id: &'a NetworkId,
    /// The peer id that the node proved in the handshake.
    pub node_peer_id: &'a [u8],
    /// The peer id that the client proved in the handshake.
    pub client_peer_id: &'a [u8],
}

/// The device whose key signed a proof. Only [`AccessConnection::verify`] makes one.
/// It says who is at the other end and not what he may read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProvenDevice {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_id: DeviceId,
    key: DeviceAuthPublicKey,
}

/// The account behind a connection is not for a log.
impl std::fmt::Debug for ProvenDevice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProvenDevice")
            .finish_non_exhaustive()
    }
}

impl ProvenDevice {
    /// The account that the device claims, which its key signed.
    #[must_use]
    pub const fn account_id(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The device id that the device claims, which its key signed.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The key that verified the proof.
    #[must_use]
    pub const fn key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }
}

impl AccessConnection<'_> {
    /// Signs the proof of the device (`account_id`, `device_id`) over `nonce`, the
    /// challenge that the node made for this account on this connection. The proof is
    /// verified before it is returned.
    ///
    /// # Errors
    ///
    /// [`NetworkAccessProofError::Statement`] for a peer id that is not of an Ed25519
    /// key; [`NetworkAccessProofError::Internal`] if signing fails or the fresh proof
    /// does not verify.
    pub fn sign(
        &self,
        device_key: &DeviceAuthKey,
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<ProveAccess, NetworkAccessProofError> {
        let internal = |_| NetworkAccessProofError::Internal;
        let device_auth_public_key = device_key.public_key().map_err(internal)?.serialize();
        let mut proof = ProveAccess {
            account_id: *account_id.as_bytes(),
            device_id: device_id.get(),
            device_auth_public_key,
            nonce: *nonce,
            signature: [0; SIGNATURE_LEN],
        };
        let fields = self.signed_fields(&proof)?;
        proof.signature = *device_key
            .sign(NETWORK_ACCESS_DOMAIN, &fields)
            .map_err(internal)?
            .as_bytes();
        self.verify(&proof)
            .map_err(|_| NetworkAccessProofError::Internal)?;
        Ok(proof)
    }

    /// The node's check of a received proof, under the key that the proof carries. The
    /// caller matched the nonce with a challenge of its own before: this checks no
    /// more than who signed.
    ///
    /// # Errors
    ///
    /// [`NetworkAccessProofError::Statement`] for a peer id that is not of an Ed25519
    /// key or a device id outside 1 to 127, and
    /// [`NetworkAccessProofError::KeyNotCanonical`], both before the signature is
    /// checked; [`NetworkAccessProofError::InvalidSignature`] for a signature of
    /// another key, connection, network, challenge, account or device, and for one
    /// whose scalar is not reduced.
    pub fn verify(&self, proof: &ProveAccess) -> Result<ProvenDevice, NetworkAccessProofError> {
        let fields = self.signed_fields(proof)?;
        let device_id =
            DeviceId::new(proof.device_id).map_err(|_| NetworkAccessError::DeviceIdOutOfRange)?;
        let key = DeviceAuthPublicKey::from_serialized(&proof.device_auth_public_key)
            .map_err(|_| NetworkAccessProofError::KeyNotCanonical)?;
        DeviceAuthSignature::from_bytes(&proof.signature)
            .and_then(|signature| key.verify(NETWORK_ACCESS_DOMAIN, &fields, &signature))
            .map_err(|_| NetworkAccessProofError::InvalidSignature)?;
        Ok(ProvenDevice {
            account_id: proof.account_id,
            device_id,
            key,
        })
    }

    /// The bytes that the device key signs after [`NETWORK_ACCESS_DOMAIN`].
    fn signed_fields(&self, proof: &ProveAccess) -> Result<Vec<u8>, NetworkAccessError> {
        network_access_signed_fields(&NetworkAccessFields {
            network_id: self.network_id,
            node_peer_id: self.node_peer_id,
            client_peer_id: self.client_peer_id,
            nonce: &proof.nonce,
            account_id: &proof.account_id,
            device_id: proof.device_id,
            device_auth_public_key: &proof.device_auth_public_key,
        })
    }
}

#[cfg(test)]
mod tests;
