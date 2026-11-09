// SPDX-License-Identifier: AGPL-3.0-only
//! The test-only signers of a conflicting record: an `IdentityDoc` or a
//! `DeviceList` of an account, `XEdDSA`-signed by its identity key and
//! ML-DSA-65-signed by a PQ key of another seed (ADR 0012 section 2.8).
//!
//! A seed holder can always make such a record; a verifier that pinned the
//! account's PQ key refuses it (`RecordError::PinnedKeyChanged`), and a
//! verifier with no pin takes the foreign key under trust on first use. Tests
//! need the record to prove both. The product must never make it, so
//! [`RecordSigner::new`] refuses the pair and this module exists only for
//! tests and the `test-support` feature, which only dev-dependencies enable
//! (`Rule::CryptoTestSupport`); `tools/dev/product-artifact-check.sh` refuses a
//! product artifact that carries a symbol of it (`PAC_MARKERS`).

use pigeon_proto::identity_records::{DeviceList, NetworkId};

use super::device_list::DeviceSet;
use super::identity_doc::identity_doc_fields;
use super::{RecordSigner, account_keys_of, sign_fields, signing_failure};
use crate::dual_signature::dual_sign_unpaired;
use crate::error::RecordError;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;

impl RecordSigner<'_> {
    /// An `IdentityDoc` of `version` listing `network_ids` (sorted and
    /// deduplicated, as [`RecordSigner::identity_doc`] does) for the account of
    /// `identity`, carrying the public key of `foreign_pq` and both signatures:
    /// `XEdDSA` by `identity`, ML-DSA-65 by `foreign_pq`. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::Encoding`] when the list breaks a structural rule;
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn conflicting_identity_doc_for_tests(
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

    /// A `DeviceList` of `version` with `devices` for the account of
    /// `identity`, `XEdDSA`-signed by `identity` and ML-DSA-65-signed by
    /// `foreign_pq`: the list that only a conflicting `IdentityDoc` would
    /// verify. Test-only.
    ///
    /// # Errors
    ///
    /// [`RecordError::Internal`] if a library refuses to sign.
    pub fn conflicting_device_list_for_tests(
        identity: &IdentityPrivateKey,
        foreign_pq: &IdentityPqKey,
        version: u64,
        devices: &DeviceSet,
    ) -> Result<Vec<u8>, RecordError> {
        let identity_public = identity.public_key().map_err(signing_failure)?;
        let keys = account_keys_of(identity_public, foreign_pq)?;
        sign_fields(
            DeviceList {
                account_id: *keys.account_id().as_bytes(),
                version,
                devices: devices.entries(),
            },
            |domain, signed_fields| dual_sign_unpaired(identity, foreign_pq, domain, signed_fields),
        )
    }
}
