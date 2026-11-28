// SPDX-License-Identifier: AGPL-3.0-only
//! Signing and verifying the identity records of spec §3.1:
//! `IdentityDoc`, `DeviceList` and `Profile`, dual-signed from v1 (ADR 0012
//! section 2.8). `pigeon-proto` owns their wire form, their structural rules
//! and the canonical bytes the identity signs (`pigeon_proto::identity_records`);
//! this module adds everything that needs cryptography.
//!
//! A verifier, for every record, in this order (the cheap checks first, and
//! nothing is hashed or verified before the canonical-form check):
//!
//! 1. size cap, protobuf, canonical encoding and structure (`pigeon-proto`);
//! 2. every key in canonical form ([`IdentityPublicKey::from_serialized`],
//!    [`DeviceAuthPublicKey::from_serialized`]; ADR 0001 section 2.9);
//! 3. the account: `account_id` is the account being checked, and for an
//!    `IdentityDoc` it is `AccountId::of` the record's own two identity keys
//!    (the classical key and the hash of the PQ key, spec section 3.13.7);
//! 4. the version: higher than the one the verifier knows, or refused (spec
//!    §3.1, [`check_newer`]);
//! 5. the pin: a PQ key other than the one the verifier pinned is refused (ADR
//!    0012 section 2.8);
//! 6. both signatures over `domain || layout`, rebuilt from the decoded values
//!    (ADR 0011 section 2.1), with the keys of an [`AccountKeys`]: from a
//!    verified `IdentityDoc` or from the account's own seed, never from an
//!    unsigned field (ADR 0012 section 2.8). `XEdDSA` is checked first and
//!    ML-DSA-87 only if it passed (ADR 0014 section 2.5).
//!
//! The entries named `*_gated` are a node's: the same body with a
//! [`Slot`](crate::signature_gate::Slot), asked between steps 5 and 6
//! ([`crate::signature_gate`]).
//!
//! [`device_list::DeviceSet`] is the content of a `DeviceList` with the merge of spec
//! §3.1: additions and revocations are unioned and a revocation always wins.
//! [`device_join::DeviceListJoin`] is a node's view of an account's devices:
//! the same join, kept as state, refusing a list that revives a revoked key
//! (ADR 0014 section 2.4). [`linking_bundle`] is the temporary bundle of device
//! linking (ADR 0025): the secret `TemporaryIdentity`, the signed
//! `LinkingBundle`, the `VerifiedLinkingBundle` witness and the verified
//! linking target.
//!
//! A signer refuses an identity key and a PQ key of two seeds
//! ([`RecordSigner::new`]). The only signers of such a pair are the test-only
//! ones of `conflicting_signer`, compiled for tests and the `test-support`
//! feature only (ADR 0012 section 2.8).
//!
//! A record of a pinned account that carries another PQ key is refused by
//! every verifier above (step 5). [`identity_conflict::IdentityConflict::prove`]
//! is the one reader of such an `IdentityDoc`: from its classical signature
//! alone it proves the conflict, and it never yields a verified record or a key
//! to pin (ADR 0012 section 2.8).
//!
//! [`IdentityPublicKey::from_serialized`]: crate::identity::IdentityPublicKey::from_serialized
//! [`DeviceAuthPublicKey::from_serialized`]: crate::device_auth::DeviceAuthPublicKey::from_serialized

#[cfg(any(test, feature = "test-support"))]
pub mod conflicting_signer;
pub mod device_join;
pub mod device_list;
pub mod identity_conflict;
pub mod identity_doc;
pub mod linking_bundle;
pub mod profile;

use pigeon_proto::identity_records::{
    self as wire_records, IdentityRecordFields, RecordExtras, RecordSignature, Signed,
};

use crate::account::{AccountId, IdentityPqKeyHash};
use crate::dual_signature::{DualSignature, dual_sign, dual_verify};
use crate::error::{CryptoError, RecordError};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_pq::{IdentityPqKey, IdentityPqPublicKey};

/// The two public keys of an account, the hash of its PQ key and its
/// `AccountId`.
///
/// Only two places make one: [`identity_doc::VerifiedIdentityDoc::verify`], where both keys
/// come from the signed fields of an `IdentityDoc` whose two keys hash to the
/// account, and [`RecordSigner::new`], from the account's own private keys.
/// Either way the `AccountId` is computed from both keys of the value (spec
/// section 3.13.7). So a `DeviceList` or `Profile` is never checked against a key taken
/// from an unsigned field (ADR 0012 section 2.8).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountKeys {
    account_id: AccountId,
    identity: IdentityPublicKey,
    identity_pq: IdentityPqPublicKey,
    pq_key_hash: IdentityPqKeyHash,
}

impl AccountKeys {
    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The identity public key.
    #[must_use]
    pub const fn identity_public_key(&self) -> &IdentityPublicKey {
        &self.identity
    }

    /// The ML-DSA-87 identity public key: the value a contact pins.
    #[must_use]
    pub const fn identity_pq_public_key(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `pq_key_hash` of the ML-DSA-87 key (spec section 3.13.7): the half
    /// of the `AccountId` input that commits to the PQ key, computed once with
    /// the `AccountId`. It is what the account's own outbound headers claim;
    /// a hash received in a header is a `ClaimedPqKeyHash`, never this type.
    #[must_use]
    pub const fn pq_key_hash(&self) -> &IdentityPqKeyHash {
        &self.pq_key_hash
    }
}

/// Signs records for the account whose private keys it borrows. Holds no
/// secret of its own (the keys stay with their owners, wiped on their drop).
pub struct RecordSigner<'keys> {
    identity: &'keys IdentityPrivateKey,
    identity_pq: &'keys IdentityPqKey,
    keys: AccountKeys,
}

impl<'keys> RecordSigner<'keys> {
    /// A signer for the account of `identity` and `identity_pq`, which must
    /// come from the same seed (`Seed::identity` and `Seed::identity_pq`).
    ///
    /// # Errors
    ///
    /// [`RecordError::UnpairedIdentityKeys`] when `identity_pq` was not derived
    /// from the seed of `identity` (ADR 0012 section 2.8), checked before the
    /// PQ public key is expanded; [`RecordError::Internal`] if a public key
    /// cannot be derived (never for keys derived from a seed).
    pub fn new(
        identity: &'keys IdentityPrivateKey,
        identity_pq: &'keys IdentityPqKey,
    ) -> Result<Self, RecordError> {
        let identity_public = identity.public_key().map_err(signing_failure)?;
        if identity_public.serialize() != *identity_pq.paired_identity_key() {
            return Err(RecordError::UnpairedIdentityKeys);
        }
        let keys = account_keys_of(identity_public, identity_pq)?;
        Ok(Self {
            identity,
            identity_pq,
            keys,
        })
    }

    /// The account's public keys, as a verifier of its own records needs them.
    #[must_use]
    pub const fn keys(&self) -> &AccountKeys {
        &self.keys
    }

    /// Dual-signs `fields` and returns the encoded record.
    fn sign<F: RecordCodec>(&self, fields: F) -> Result<Vec<u8>, RecordError> {
        sign_fields(fields, |domain, signed_fields| {
            dual_sign(self.identity, self.identity_pq, domain, signed_fields)
        })
    }

    /// The extras a new record of kind `F` carries from the account's own
    /// records it replaces (spec §3.10.3, writer carry-forward): every account
    /// in `replaced_accounts` must be this one, then the extras of the base
    /// that `base_extras` gives are carried, and none when it gives no base.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when a replaced record is another
    /// account's, checked before `base_extras` runs; the error of `base_extras`.
    fn carried_extras<'record, F: IdentityRecordFields>(
        &self,
        replaced_accounts: impl IntoIterator<Item = &'record AccountId>,
        base_extras: impl FnOnce() -> Result<Option<&'record RecordExtras>, RecordError>,
    ) -> Result<RecordExtras, RecordError> {
        let account_id = self.keys().account_id();
        if replaced_accounts
            .into_iter()
            .any(|replaced| replaced != account_id)
        {
            return Err(RecordError::WrongAccount);
        }
        Ok(base_extras()?.map_or_else(RecordExtras::empty, F::carried_from))
    }
}

/// The public keys and the `AccountId` of an identity key and a PQ key.
fn account_keys_of(
    identity_public: IdentityPublicKey,
    identity_pq: &IdentityPqKey,
) -> Result<AccountKeys, RecordError> {
    let identity_pq = identity_pq.public_key().map_err(signing_failure)?;
    Ok(AccountKeys::of(identity_public, identity_pq))
}

impl AccountKeys {
    /// The keys with the `AccountId` computed from both of them. Private to
    /// this module and its children: the two callers are the verifier, after
    /// the canonical and length checks, and the signer, from one seed.
    fn of(identity: IdentityPublicKey, identity_pq: IdentityPqPublicKey) -> Self {
        let pq_key_hash = IdentityPqKeyHash::of(&identity_pq);
        let account_id = AccountId::of(&identity, &pq_key_hash);
        Self {
            account_id,
            identity,
            identity_pq,
            pq_key_hash,
        }
    }
}

/// The one signing body of every record: the signed message of `fields`,
/// `sign_message` over `domain || layout` (the record's own domain, never one
/// a caller chooses), then the encoded record with both signatures.
fn sign_fields<F: RecordCodec>(
    fields: F,
    sign_message: impl FnOnce(&[u8], &[u8]) -> Result<DualSignature, CryptoError>,
) -> Result<Vec<u8>, RecordError> {
    let message = fields.signed_message()?;
    let signed_fields = message
        .strip_prefix(F::DOMAIN)
        .ok_or(RecordError::Internal)?;
    let signature = sign_message(F::DOMAIN, signed_fields).map_err(signing_failure)?;
    let signature =
        RecordSignature::new(*signature.classical(), Box::new(*signature.post_quantum()));
    Ok(F::encode(&Signed { fields, signature })?)
}

/// The version rule of spec §3.1: a record whose version is equal to or lower
/// than the one the verifier knows is refused. `known` is `None` when the
/// verifier has no record of that kind for the account yet.
///
/// # Errors
///
/// [`RecordError::NotNewer`] when `received <= known`.
pub const fn check_newer(received: u64, known: Option<u64>) -> Result<(), RecordError> {
    match known {
        Some(known) if received <= known => Err(RecordError::NotNewer { received, known }),
        _ => Ok(()),
    }
}

/// The version after `version`.
fn next_version(version: u64) -> Result<u64, RecordError> {
    version.checked_add(1).ok_or(RecordError::VersionExhausted)
}

/// The encoding entry points of the three `pigeon-proto` records, so the
/// signing and verifying steps are written once.
trait RecordCodec: IdentityRecordFields + Sized {
    fn encode(signed: &Signed<Self>) -> Result<Vec<u8>, wire_records::RecordEncodingError>;
    fn decode(bytes: &[u8]) -> Result<Signed<Self>, wire_records::RecordEncodingError>;
}

impl RecordCodec for wire_records::IdentityDoc {
    fn encode(signed: &Signed<Self>) -> Result<Vec<u8>, wire_records::RecordEncodingError> {
        signed.encode()
    }

    fn decode(bytes: &[u8]) -> Result<Signed<Self>, wire_records::RecordEncodingError> {
        Signed::<Self>::decode(bytes)
    }
}

impl RecordCodec for wire_records::DeviceList {
    fn encode(signed: &Signed<Self>) -> Result<Vec<u8>, wire_records::RecordEncodingError> {
        signed.encode()
    }

    fn decode(bytes: &[u8]) -> Result<Signed<Self>, wire_records::RecordEncodingError> {
        Signed::<Self>::decode(bytes)
    }
}

impl RecordCodec for wire_records::Profile {
    fn encode(signed: &Signed<Self>) -> Result<Vec<u8>, wire_records::RecordEncodingError> {
        signed.encode()
    }

    fn decode(bytes: &[u8]) -> Result<Signed<Self>, wire_records::RecordEncodingError> {
        Signed::<Self>::decode(bytes)
    }
}

/// Steps 3 to 6 of the module documentation for a decoded record whose keys
/// were already validated (step 2): the account, the version, the pin, then both
/// signatures over the rebuilt bytes.
fn verify_decoded<F: RecordCodec>(
    signed: &Signed<F>,
    keys: &AccountKeys,
    pinned_pq: Option<&IdentityPqPublicKey>,
    known_version: Option<u64>,
) -> Result<(), RecordError> {
    verify_decoded_with(signed, keys, pinned_pq, known_version, || Ok(()))
}

/// [`verify_decoded`] with `before_signature` called after every check that
/// needs no signature and right before the first one. `FnOnce`: one record asks
/// once. A refusal of the hook ends the check with no signature run.
fn verify_decoded_with<F: RecordCodec, R: From<RecordError>>(
    signed: &Signed<F>,
    keys: &AccountKeys,
    pinned_pq: Option<&IdentityPqPublicKey>,
    known_version: Option<u64>,
    before_signature: impl FnOnce() -> Result<(), R>,
) -> Result<(), R> {
    if signed.fields.account_id() != keys.account_id.as_bytes() {
        return Err(RecordError::WrongAccount.into());
    }
    check_newer(signed.fields.version(), known_version)?;
    let message = signed.fields.signed_message().map_err(RecordError::from)?;
    let signed_fields = message
        .strip_prefix(F::DOMAIN)
        .ok_or(RecordError::Internal)?;
    let signature = DualSignature::from_parts(
        signed.signature.classical(),
        signed.signature.post_quantum(),
    )
    .map_err(|_| RecordError::InvalidSignature)?;
    // Here and not only inside `dual_verify`: the compare needs no signature, so a
    // record with another key is refused without holding or waiting for a permit.
    if pinned_pq.is_some_and(|pinned| *pinned != keys.identity_pq) {
        return Err(RecordError::PinnedKeyChanged.into());
    }
    before_signature()?;
    dual_verify(
        &keys.identity,
        &keys.identity_pq,
        pinned_pq,
        F::DOMAIN,
        signed_fields,
        &signature,
    )
    .map_err(|error| match error {
        CryptoError::PinnedKeyChanged => RecordError::PinnedKeyChanged,
        _ => RecordError::InvalidSignature,
    })?;
    Ok(())
}

/// A signing step failed inside a library; the cause is dropped.
const fn signing_failure(_cause: CryptoError) -> RecordError {
    RecordError::Internal
}

#[cfg(test)]
mod gated_tests;
#[cfg(test)]
mod tests;
