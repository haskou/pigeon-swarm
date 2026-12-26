// SPDX-License-Identifier: AGPL-3.0-only
//! `ProveAccess` and its answer (ADR 0039 section 2.1): the proof of an account on
//! one connection, and the networks of the node that this account is in.
//!
//! Field rules only: `pigeon-crypto` checks that the key is canonical and that the
//! signature verifies.

use std::fmt;

use super::limits::SIGNATURE_BYTES;
use super::{DirectoryResponse, DirectoryWireError, WireField, wire};
use crate::challenge::ChallengeNonce;
use crate::identity_records::{
    ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_NETWORKS, NetworkId,
};

/// The most networks one answer names: those an `IdentityDoc` lists at most, and
/// the public one.
pub const MAX_ACCESS_NETWORKS: usize = MAX_NETWORKS + 1;

/// The proof that a device of an account is at the other end of the connection.
#[derive(Clone, PartialEq, Eq)]
pub struct ProveAccess {
    /// The account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The device, in `1..=127`.
    pub device_id: u8,
    /// The device authentication public key, as received.
    pub device_auth_public_key: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    /// The challenge that the signature is over.
    pub nonce: ChallengeNonce,
    /// `XEdDSA` signature over `domain || fields`:
    /// [`NETWORK_ACCESS_DOMAIN`](crate::network_access::NETWORK_ACCESS_DOMAIN), then
    /// [`network_access_signed_fields`](crate::network_access::network_access_signed_fields).
    pub signature: [u8; SIGNATURE_BYTES],
}

/// The device and the nonce: the account behind a connection is not for a log.
impl fmt::Debug for ProveAccess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProveAccess")
            .field("device_id", &self.device_id)
            .field("nonce", &self.nonce)
            .finish_non_exhaustive()
    }
}

fn exact<const N: usize>(bytes: &[u8], field: WireField) -> Result<[u8; N], DirectoryWireError> {
    bytes
        .try_into()
        .map_err(|_| DirectoryWireError::InvalidField(field))
}

impl ProveAccess {
    pub(super) fn from_wire(
        message: &wire::ProveAccessRequest,
    ) -> Result<Self, DirectoryWireError> {
        Ok(Self {
            account_id: exact(&message.account_id, WireField::AccountId)?,
            device_id: super::request::device_id(message.device_id)?,
            device_auth_public_key: exact(
                &message.device_auth_public_key,
                WireField::DeviceAuthPublicKey,
            )?,
            nonce: ChallengeNonce::new(exact(&message.nonce, WireField::Nonce)?),
            signature: exact(&message.signature, WireField::Signature)?,
        })
    }

    pub(super) fn to_wire(&self) -> wire::ProveAccessRequest {
        wire::ProveAccessRequest {
            account_id: self.account_id.to_vec(),
            device_id: u32::from(self.device_id),
            device_auth_public_key: self.device_auth_public_key.to_vec(),
            nonce: self.nonce.as_bytes().to_vec(),
            signature: self.signature.to_vec(),
        }
    }
}

/// One list has one encoding: strictly ascending, so with no id twice.
fn check_networks(networks: &[NetworkId]) -> Result<(), DirectoryWireError> {
    let ascending = networks.is_sorted_by(|one, next| one < next);
    if networks.len() > MAX_ACCESS_NETWORKS || !ascending {
        return Err(DirectoryWireError::InvalidField(WireField::NetworkIds));
    }
    Ok(())
}

pub(super) fn response(
    message: wire::ProveAccessResponse,
) -> Result<DirectoryResponse, DirectoryWireError> {
    let networks = message
        .network_ids
        .into_iter()
        .map(NetworkId::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DirectoryWireError::InvalidField(WireField::NetworkIds))?;
    check_networks(&networks)?;
    Ok(DirectoryResponse::ProveAccess {
        networks,
        incomplete: message.incomplete,
    })
}

pub(super) fn response_message(
    networks: &[NetworkId],
    incomplete: bool,
) -> Result<wire::ProveAccessResponse, DirectoryWireError> {
    check_networks(networks)?;
    Ok(wire::ProveAccessResponse {
        network_ids: networks.iter().map(|id| id.as_bytes().to_vec()).collect(),
        incomplete,
    })
}
