// SPDX-License-Identifier: AGPL-3.0-only
//! The test-only signers of a record with a foreign PQ key: an `IdentityDoc` or
//! a `DeviceList`, `XEdDSA`-signed by an identity key and ML-DSA-87-signed by a
//! PQ key of another seed (ADR 0012 section 2.8).
//!
//! Two records, each with its own signers: (a) a conflict record
//! (`conflicting_*_for_tests`), the victim's account with a foreign PQ key,
//! refused before any signature (`RecordError::WrongAccount`) and read only by
//! `IdentityConflict::prove`; (b) a shared-classical-key account
//! (`shared_classical_key_*_for_tests`), self-consistent, refused by the pin
//! (`RecordError::PinnedKeyChanged`). The product must never make one:
//! [`RecordSigner::new`] refuses the pair, and this module exists only for
//! tests and the `test-support` feature (`Rule::CryptoTestSupport`;
//! `PAC_MARKERS` of `tools/dev/product-artifact-check.sh`). Notes: ADR 0012
//! section 2.13, `identity_records/conflicting_signer.rs`.

use pigeon_proto::identity_records::{NetworkId, RecordExtras};

use super::device_list::DeviceSet;
use super::identity_doc::identity_doc_fields;
use super::{AccountKeys, RecordSigner, account_keys_of, sign_fields, signing_failure};
use crate::account::AccountId;
use crate::dual_signature::dual_sign_unpaired;
use crate::error::RecordError;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;

impl RecordSigner<'_> {
    /// Mode (a): the conflict `IdentityDoc` of `version` listing `network_ids`
    /// (sorted and deduplicated, as [`RecordSigner::identity_doc`] does) under
    /// the victim's real account `victim.account_id()`, carrying the victim's
    /// classical key and the public key of `foreign_pq`, with both signatures:
    /// `XEdDSA` by `identity`, ML-DSA-87 by `foreign_pq`. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when `identity` is not the classical key
    /// of `victim`; [`RecordError::Encoding`] when the list breaks a structural
    /// rule; [`RecordError::Internal`] if a library refuses to sign.
    pub fn conflicting_identity_doc_for_tests(
        identity: &IdentityPrivateKey,
        victim: &AccountKeys,
        foreign_pq: &IdentityPqKey,
        version: u64,
        network_ids: Vec<NetworkId>,
    ) -> Result<Vec<u8>, RecordError> {
        let keys = victims_classical_key_with(identity, victim, foreign_pq)?;
        let mut fields = identity_doc_fields(&keys, version, network_ids);
        fields.account_id = *victim.account_id().as_bytes();
        sign_fields(fields, |domain, signed_fields| {
            dual_sign_unpaired(identity, foreign_pq, domain, signed_fields)
        })
    }

    /// Mode (a): the `DeviceList` of `version` with `devices` under the
    /// victim's real account, `XEdDSA`-signed by `identity` and
    /// ML-DSA-87-signed by `foreign_pq`. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when `identity` is not the classical key
    /// of `victim`; [`RecordError::Internal`] if a library refuses to sign.
    pub fn conflicting_device_list_for_tests(
        identity: &IdentityPrivateKey,
        victim: &AccountKeys,
        foreign_pq: &IdentityPqKey,
        version: u64,
        devices: &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> {
        victims_classical_key_with(identity, victim, foreign_pq)?;
        device_list_of(identity, foreign_pq, victim.account_id(), version, devices)
    }

    /// Mode (b): the `IdentityDoc` of `version` listing `network_ids` of the
    /// account of `identity` and `foreign_pq`: self-consistent, another
    /// account than the one of `identity`'s own seed, with the same classical
    /// key. Signed by `identity` (`XEdDSA`) and `foreign_pq` (ML-DSA-87).
    /// Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::Encoding`] when the list breaks a structural rule;
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn shared_classical_key_identity_doc_for_tests(
        identity: &IdentityPrivateKey,
        foreign_pq: &IdentityPqKey,
        version: u64,
        network_ids: Vec<NetworkId>,
    ) -> Result<Vec<u8>, RecordError> {
        let identity_public = identity.public_key().map_err(signing_failure)?;
        let keys = account_keys_of(identity_public, foreign_pq)?;
        sign_fields(
            identity_doc_fields(&keys, version, network_ids),
            |domain, signed_fields| dual_sign_unpaired(identity, foreign_pq, domain, signed_fields),
        )
    }

    /// Mode (b): the `DeviceList` of `version` with `devices` of the account
    /// of `identity` and `foreign_pq`, the list of the doc of
    /// [`Self::shared_classical_key_identity_doc_for_tests`]. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn shared_classical_key_device_list_for_tests(
        identity: &IdentityPrivateKey,
        foreign_pq: &IdentityPqKey,
        version: u64,
        devices: &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> {
        let identity_public = identity.public_key().map_err(signing_failure)?;
        let keys = account_keys_of(identity_public, foreign_pq)?;
        device_list_of(identity, foreign_pq, keys.account_id(), version, devices)
    }
}

/// The keys of `identity` and `foreign_pq`, with their own self-consistent
/// account, once `identity` is proven to be the victim's classical key.
fn victims_classical_key_with(
    identity: &IdentityPrivateKey,
    victim: &AccountKeys,
    foreign_pq: &IdentityPqKey,
) -> Result<AccountKeys, RecordError> {
    let identity_public = identity.public_key().map_err(signing_failure)?;
    if identity_public != *victim.identity_public_key() {
        return Err(RecordError::WrongAccount);
    }
    account_keys_of(identity_public, foreign_pq)
}

/// The `DeviceList` of `account`, signed by `identity` and `foreign_pq`.
fn device_list_of(
    identity: &IdentityPrivateKey,
    foreign_pq: &IdentityPqKey,
    account: &AccountId,
    version: u64,
    devices: &DeviceSet,
) -> Result<Vec<u8>, RecordError> {
    sign_fields(
        devices.list_fields(*account, version, RecordExtras::empty()),
        |domain, signed_fields| dual_sign_unpaired(identity, foreign_pq, domain, signed_fields),
    )
}
