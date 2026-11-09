// SPDX-License-Identifier: AGPL-3.0-only
//! `IdentityDoc`: the record that carries the account's two public keys, so
//! the one every other record of the account is checked against.

use pigeon_proto::identity_records::{IdentityDoc, NetworkId, Signed};

use super::{AccountKeys, RecordCodec, RecordSigner, verify_decoded_with};
use crate::account::AccountId;
use crate::error::RecordError;
use crate::identity::IdentityPublicKey;
use crate::identity_pq::IdentityPqPublicKey;
use crate::signature_gate::{Gated, Slot};

/// An `IdentityDoc` whose canonical form, account binding, version and both
/// signatures were checked. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedIdentityDoc {
    keys: AccountKeys,
    version: u64,
    network_ids: Vec<NetworkId>,
}

impl VerifiedIdentityDoc {
    /// Verifies a received `IdentityDoc` for `expected_account`.
    ///
    /// The identity key must be canonical and hash to `expected_account`
    /// (ADR 0001 section 2.9), the record's `account_id` must be that account,
    /// the version must be newer than `known_version` (spec §3.1), and both
    /// signatures must verify under the record's own two keys; the PQ key is
    /// inside the bytes the classical signature covers (ADR 0012 section 2.8).
    /// `pinned_pq` is the PQ key this verifier pinned for the account, if any:
    /// a different one is refused.
    ///
    /// # Errors
    ///
    /// The first check that fails, as a [`RecordError`].
    pub fn verify(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
    ) -> Result<Self, RecordError> {
        Self::verify_with(bytes, expected_account, pinned_pq, known_version, || Ok(()))
    }

    /// [`Self::verify`] for a node: `slot` is asked after every check that needs
    /// no signature and right before the first signature.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify`].
    pub fn verify_gated(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
        slot: &mut Slot<'_>,
    ) -> Result<Self, Gated<RecordError>> {
        Self::verify_with(bytes, expected_account, pinned_pq, known_version, || {
            slot.before_signature()
        })
    }

    /// The one body of [`Self::verify`] and [`Self::verify_gated`].
    fn verify_with<R: From<RecordError>>(
        bytes: &[u8],
        expected_account: &AccountId,
        pinned_pq: Option<&IdentityPqPublicKey>,
        known_version: Option<u64>,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<Self, R> {
        let signed = <IdentityDoc as RecordCodec>::decode(bytes).map_err(RecordError::from)?;
        let identity = IdentityPublicKey::from_serialized(&signed.fields.identity_public_key)
            .map_err(|_| RecordError::InvalidKey)?;
        let account_id = AccountId::of(&identity);
        if account_id != *expected_account {
            return Err(RecordError::WrongAccount.into());
        }
        let identity_pq =
            IdentityPqPublicKey::from_bytes(signed.fields.identity_pq_public_key.as_slice())
                .map_err(|_| RecordError::InvalidKey)?;
        let keys = AccountKeys {
            account_id,
            identity,
            identity_pq,
        };
        verify_decoded_with(&signed, &keys, pinned_pq, known_version, before_signature)?;
        let Signed { fields, .. } = signed;
        Ok(Self {
            keys,
            version: fields.version,
            network_ids: fields.network_ids,
        })
    }

    /// The account's keys, to verify its `DeviceList` and `Profile` and to pin
    /// the PQ key.
    #[must_use]
    pub const fn keys(&self) -> &AccountKeys {
        &self.keys
    }

    /// The record version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The networks that list the identity, in ascending order.
    #[must_use]
    pub fn network_ids(&self) -> &[NetworkId] {
        &self.network_ids
    }
}

impl RecordSigner<'_> {
    /// Signs an `IdentityDoc` of `version` listing `network_ids`, with both
    /// keys of the account. The list is sorted and deduplicated first, so
    /// the caller does not have to (the record has one order).
    ///
    /// # Errors
    ///
    /// [`RecordError::Encoding`] when the list breaks a structural rule (too
    /// many networks); [`RecordError::Internal`] if a library refuses to sign.
    pub fn identity_doc(
        &self,
        version: u64,
        network_ids: Vec<NetworkId>,
    ) -> Result<Vec<u8>, RecordError> {
        self.sign(identity_doc_fields(self.keys(), version, network_ids))
    }
}

/// The fields of an `IdentityDoc` of `version` carrying both keys of `keys`
/// and `network_ids`, sorted and deduplicated (the record has one order).
pub(super) fn identity_doc_fields(
    keys: &AccountKeys,
    version: u64,
    network_ids: Vec<NetworkId>,
) -> IdentityDoc {
    let mut network_ids = network_ids;
    network_ids.sort_unstable();
    network_ids.dedup();
    IdentityDoc {
        account_id: *keys.account_id().as_bytes(),
        version,
        identity_public_key: keys.identity_public_key().serialize(),
        identity_pq_public_key: Box::new(*keys.identity_pq_public_key().as_bytes()),
        network_ids,
    }
}
