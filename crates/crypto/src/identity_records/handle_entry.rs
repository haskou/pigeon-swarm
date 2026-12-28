// SPDX-License-Identifier: AGPL-3.0-only
//! `HandleEntry`: a username bound to an account, signed by both identity
//! keys (spec 3.6.4, ADR 0012 section 10.6).
//!
//! Every path that takes in an entry runs the refusal order of spec 3.6.4 and
//! stops at the first failure. [`PendingHandleEntry::check`] runs steps 1 to 8
//! (size cap, decode and canonical re-encode, exact lengths in `pigeon-proto`;
//! field rules; canonical classical key; `pq_key_hash`; `AccountId`; the
//! storage key of the index the record names) and runs no signature. The node
//! runs the rest of step 8 against what it holds (seal, version, slots), then
//! [`PendingHandleEntry::verify_signatures_gated`] asks the verification gate
//! and runs steps 9 (`XEdDSA`) and 10 (ML-DSA-87); a client with no gate calls
//! [`PendingHandleEntry::verify_signatures`]. Only these give a
//! [`VerifiedHandleEntry`]. The PQ key is the one the entry carries: it is
//! trusted because the `AccountId` commits to it (step 7), before any
//! signature.

use std::fmt;

use pigeon_proto::handle_entry::{
    HANDLE_ENTRY_DOMAIN, HANDLE_ENTRY_LIFETIME_SECONDS, HandleEntry, HandleEntryEncodingError,
    HandleKind, HandleNameField, SignedHandleEntry,
};
use pigeon_proto::identity_records::{NetworkId, RecordSignature};

use super::{AccountKeys, RecordSigner};
use crate::account::AccountId;
use crate::dual_signature::{DualSignature, dual_sign, dual_verify};
use crate::handle::index_key::{HandleIndexKey, IndexKind};
use crate::handle::name::{HandleName, HandleNameError, ReservedNames};
use crate::identity::IdentityPublicKey;
use crate::identity_pq::IdentityPqPublicKey;
use crate::signature_gate::{Gated, Slot};

/// The config values a verifier applies at step 4 (spec 3.6.3 and 3.6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleEntryRules {
    reserved: ReservedNames,
    max_clock_skew_seconds: u64,
}

impl HandleEntryRules {
    /// The rules of the validated config: the reserved names and how far
    /// `published_at` may be ahead of the verifier's clock (5 minutes by
    /// default, a value of the config).
    #[must_use]
    pub const fn new(reserved: ReservedNames, max_clock_skew_seconds: u64) -> Self {
        Self {
            reserved,
            max_clock_skew_seconds,
        }
    }

    /// The part of a `stored` time (the `published_at` of a record a node held,
    /// or of the entry that introduced a name) that a device or a node may
    /// follow at `now`: the time itself while it is not later than `now` plus
    /// the skew (equal is followed), else 0, the value before the first record.
    /// An honest node with a right clock holds no later time, so a later one
    /// was taken while a clock was wrong and must not decide what is signed or
    /// when a rename is open (spec 3.6.4, bound of `published_at`).
    #[must_use]
    pub const fn usable_published_at(&self, stored: u64, now: u64) -> u64 {
        if self.is_ahead(stored, now) {
            0
        } else {
            stored
        }
    }

    /// Whether `published_at` is later than `now` plus the skew: the one
    /// comparison of step 4 and of [`Self::usable_published_at`].
    const fn is_ahead(&self, published_at: u64, now: u64) -> bool {
        published_at > now.saturating_add(self.max_clock_skew_seconds)
    }
}

/// Where and when an entry is checked.
#[derive(Debug, Clone, Copy)]
pub struct HandleEntryContext<'a> {
    /// The network the entry is stored or read in.
    pub network_id: &'a NetworkId,
    /// The key the entry was sent, stored or looked up under.
    pub received_under: &'a HandleIndexKey,
    /// The verifier's clock, Unix time in seconds.
    pub now: u64,
}

/// A `HandleEntry` that passed steps 1 to 8 of spec 3.6.4 and whose
/// signatures are not checked yet. Its fields are what a node needs for its
/// own step-8 checks; it is never stored, served or shown.
#[must_use = "an entry is accepted only after verify_signatures"]
pub struct PendingHandleEntry {
    signed: SignedHandleEntry,
    name: HandleName,
    is_name_reserved: bool,
    keys: AccountKeys,
    index_key: HandleIndexKey,
    bytes: Vec<u8>,
}

impl PendingHandleEntry {
    /// Steps 1 to 8 of the refusal order of spec 3.6.4, with no signature.
    ///
    /// # Errors
    ///
    /// The first step that fails, as a [`HandleEntryError`]. An entry whose
    /// keys do not hash to its account stops at step 7.
    pub fn check(
        bytes: &[u8],
        rules: &HandleEntryRules,
        context: &HandleEntryContext<'_>,
    ) -> Result<Self, HandleEntryError> {
        let signed = SignedHandleEntry::decode(bytes)?;
        let (name, is_name_reserved) = check_fields(&signed.fields, rules, context)?;
        let identity = IdentityPublicKey::from_serialized(&signed.fields.identity_public_key)
            .map_err(|_| HandleEntryError::InvalidKey)?;
        let identity_pq =
            IdentityPqPublicKey::from_bytes(signed.fields.identity_pq_public_key.as_slice())
                .map_err(|_| HandleEntryError::InvalidKey)?;
        let keys = AccountKeys::of(identity, identity_pq);
        if keys.account_id.as_bytes() != &signed.fields.account_id {
            return Err(HandleEntryError::WrongAccount);
        }
        // By the index the record is signed for, never by the one it came under.
        let index_key = HandleIndexKey::of(signed.fields.index.into(), &name, &keys.account_id);
        if index_key != *context.received_under {
            return Err(HandleEntryError::WrongIndexKey);
        }
        Ok(Self {
            signed,
            name,
            is_name_reserved,
            keys,
            index_key,
            bytes: bytes.to_vec(),
        })
    }

    /// The account, recomputed from the two carried keys (step 7).
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.keys.account_id
    }

    /// Entry or withdrawal.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        self.signed.fields.kind
    }

    /// The version, for the node's check against the record it holds.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.signed.fields.version
    }

    /// The signed publication time, Unix seconds.
    #[must_use]
    pub const fn published_at(&self) -> u64 {
        self.signed.fields.published_at
    }

    /// Whether the name of the record is reserved. [`Self::check`] refuses an entry under such a
    /// name, so only a withdrawal says yes, and the node decides whether it takes something back.
    #[must_use]
    pub const fn is_name_reserved(&self) -> bool {
        self.is_name_reserved
    }

    /// The received bytes, for the node's byte-equal check against the record
    /// it holds (a held record is accepted with no signature work).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Steps 9 and 10: the `XEdDSA` signature under the carried identity key,
    /// then the ML-DSA-87 signature under the carried PQ key, both over the
    /// same signed bytes with the domain as the ML-DSA-87 context.
    ///
    /// # Errors
    ///
    /// [`HandleEntryError::InvalidSignature`] when either does not verify.
    pub fn verify_signatures(self) -> Result<VerifiedHandleEntry, HandleEntryError> {
        self.verify_signatures_with(|| Ok(()))
    }

    /// [`Self::verify_signatures`] for a node: `slot` is asked once, right
    /// before the first signature (the verification gate, spec 4.5).
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify_signatures`].
    pub fn verify_signatures_gated(
        self,
        slot: &mut Slot<'_>,
    ) -> Result<VerifiedHandleEntry, Gated<HandleEntryError>> {
        self.verify_signatures_with(|| slot.before_signature())
    }

    /// The one body of [`Self::verify_signatures`] and
    /// [`Self::verify_signatures_gated`].
    fn verify_signatures_with<R: From<HandleEntryError>>(
        self,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<VerifiedHandleEntry, R> {
        let signature = DualSignature::from_parts(
            self.signed.signature.classical(),
            self.signed.signature.post_quantum(),
        )
        .map_err(|_| HandleEntryError::InvalidSignature)?;
        before_signature()?;
        dual_verify(
            &self.keys.identity,
            &self.keys.identity_pq,
            None,
            HANDLE_ENTRY_DOMAIN,
            &self.signed.fields.signed_fields(),
            &signature,
        )
        .map_err(|_| HandleEntryError::InvalidSignature)?;
        Ok(VerifiedHandleEntry(self))
    }
}

/// Lengths and counters only.
impl fmt::Debug for PendingHandleEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingHandleEntry")
            .field("fields", &self.signed.fields)
            .finish_non_exhaustive()
    }
}

/// Step 4, the field rules that need no hash: the name is canonical and, for an
/// entry, not reserved, the network is this one, and `published_at` is neither
/// ahead of the clock by more than the skew nor older than the lifetime.
///
/// Returns the name and whether it is reserved. A withdrawal passes under a
/// reserved name because it only takes a name back (ADR 0030 section 1).
fn check_fields(
    fields: &HandleEntry,
    rules: &HandleEntryRules,
    context: &HandleEntryContext<'_>,
) -> Result<(HandleName, bool), HandleEntryError> {
    let name = HandleName::from_canonical(fields.name.as_bytes())?;
    let reserved = rules.reserved.check(&name);
    let is_name_reserved = reserved.is_err();
    match fields.kind {
        HandleKind::Entry => reserved?,
        HandleKind::Withdrawal => {}
    }
    if fields.network_id != *context.network_id {
        return Err(HandleEntryError::WrongNetwork);
    }
    if rules.is_ahead(fields.published_at, context.now) {
        return Err(HandleEntryError::PublishedInFuture);
    }
    if fields
        .published_at
        .saturating_add(HANDLE_ENTRY_LIFETIME_SECONDS)
        < context.now
    {
        return Err(HandleEntryError::Expired);
    }
    Ok((name, is_name_reserved))
}

/// A `HandleEntry` that passed every step of spec 3.6.4 that needs no store,
/// both signatures included. Public data.
pub struct VerifiedHandleEntry(PendingHandleEntry);

impl VerifiedHandleEntry {
    /// Steps 1 to 10 in one call, for a reader with no held record to compare
    /// with (a client reading a lookup or a search).
    ///
    /// # Errors
    ///
    /// The first step that fails, as a [`HandleEntryError`].
    pub fn verify(
        bytes: &[u8],
        rules: &HandleEntryRules,
        context: &HandleEntryContext<'_>,
    ) -> Result<Self, HandleEntryError> {
        PendingHandleEntry::check(bytes, rules, context)?.verify_signatures()
    }

    /// The account the name points to.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        self.0.account_id()
    }

    /// Entry or withdrawal.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        self.0.kind()
    }

    /// The canonical name.
    #[must_use]
    pub const fn name(&self) -> &HandleName {
        &self.0.name
    }

    /// The network the entry is published in.
    #[must_use]
    pub const fn network_id(&self) -> &NetworkId {
        &self.0.signed.fields.network_id
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.0.version()
    }

    /// The signed publication time, Unix seconds.
    #[must_use]
    pub const fn published_at(&self) -> u64 {
        self.0.published_at()
    }

    /// The key the entry was checked under.
    #[must_use]
    pub const fn index_key(&self) -> &HandleIndexKey {
        &self.0.index_key
    }

    /// The record bytes, as received: a device re-sends these when it
    /// republishes, because signing again gives other bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }
}

/// Lengths and counters only.
impl fmt::Debug for VerifiedHandleEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("VerifiedHandleEntry")
            .field(&self.0)
            .finish()
    }
}

/// What a device publishes (spec 3.6.4 and 3.6.5).
#[derive(Debug, Clone, Copy)]
pub struct HandleEntryDraft<'a> {
    /// Entry or withdrawal (a withdrawal carries the old name).
    pub kind: HandleKind,
    /// The index the record is for.
    pub index: IndexKind,
    /// The canonical name.
    pub name: &'a HandleName,
    /// The network to publish in.
    pub network_id: &'a NetworkId,
    /// The account's next version in that network.
    pub version: u64,
    /// The device clock, Unix time in seconds.
    pub clock_now: u64,
    /// The account's own record this one replaces under the same key, if any.
    pub supersedes: Option<&'a VerifiedHandleEntry>,
}

impl RecordSigner<'_> {
    /// Signs a `HandleEntry` with both identity keys and returns its bytes.
    ///
    /// `published_at` is the later of the clock and the `published_at` of the
    /// replaced record, so a record never expires before the one it replaces
    /// (spec 3.6.4). The replaced record must be this account's, under the
    /// same name, network and index, with a lower version.
    ///
    /// # Errors
    ///
    /// [`HandleEntryError::WrongAccount`], [`HandleEntryError::SupersedesOtherKey`]
    /// or [`HandleEntryError::NotNewer`] for a wrong replaced record;
    /// [`HandleEntryError::Internal`] if a library refuses to sign.
    pub fn handle_entry(&self, draft: &HandleEntryDraft<'_>) -> Result<Vec<u8>, HandleEntryError> {
        let published_at = self.check_supersedes(draft)?;
        let fields = HandleEntry {
            kind: draft.kind,
            index: draft.index.into(),
            name: HandleNameField::new(draft.name.as_bytes().to_vec())?,
            account_id: *self.keys.account_id.as_bytes(),
            identity_public_key: self.keys.identity.serialize(),
            identity_pq_public_key: Box::new(*self.keys.identity_pq.as_bytes()),
            network_id: draft.network_id.clone(),
            version: draft.version,
            published_at,
        };
        let signature = dual_sign(
            self.identity,
            self.identity_pq,
            HANDLE_ENTRY_DOMAIN,
            &fields.signed_fields(),
        )
        .map_err(|_| HandleEntryError::Internal)?;
        let signature =
            RecordSignature::new(*signature.classical(), Box::new(*signature.post_quantum()));
        Ok(SignedHandleEntry { fields, signature }.encode())
    }

    /// The `published_at` of a draft, after checking the record it replaces.
    fn check_supersedes(&self, draft: &HandleEntryDraft<'_>) -> Result<u64, HandleEntryError> {
        let Some(replaced) = draft.supersedes else {
            return Ok(draft.clock_now);
        };
        if replaced.account_id() != self.keys.account_id() {
            return Err(HandleEntryError::WrongAccount);
        }
        if replaced.name() != draft.name
            || replaced.network_id() != draft.network_id
            || replaced.index_key().kind() != draft.index
        {
            return Err(HandleEntryError::SupersedesOtherKey);
        }
        if draft.version <= replaced.version() {
            return Err(HandleEntryError::NotNewer {
                received: draft.version,
                known: replaced.version(),
            });
        }
        Ok(draft.clock_now.max(replaced.published_at()))
    }
}

/// Why a `HandleEntry` was refused or not signed. Carries no name, key or
/// signature byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandleEntryError {
    /// Steps 1 to 3: size, layout, `kind` byte or canonical form (`pigeon-proto`).
    #[error("handle entry refused by its encoding")]
    Encoding(#[from] HandleEntryEncodingError),
    /// Step 4: the name is not canonical, or it is reserved and the record is
    /// an entry.
    #[error("handle entry name refused")]
    Name(#[from] HandleNameError),
    /// Step 4: the entry is for another network.
    #[error("handle entry belongs to another network")]
    WrongNetwork,
    /// Step 4: `published_at` is later than the clock plus the allowed skew.
    #[error("handle entry is published in the future")]
    PublishedInFuture,
    /// Step 4: `published_at` is older than the lifetime of 90 days.
    #[error("handle entry has expired")]
    Expired,
    /// Step 5: the identity key is not a canonical public key.
    #[error("a key in the handle entry is not valid")]
    InvalidKey,
    /// Step 7: the two keys do not hash to the entry's `account_id`; or, for
    /// the signer, the replaced record is another account's.
    #[error("the handle entry keys do not belong to its account")]
    WrongAccount,
    /// Step 8: the key recomputed from the entry (its index, name and account)
    /// is not the key it came under.
    #[error("the handle entry is not under its own key")]
    WrongIndexKey,
    /// Steps 9 and 10: one of the two signatures, or both, does not verify.
    #[error("the handle entry signature does not verify")]
    InvalidSignature,
    /// The signer's version is not higher than the replaced record's.
    #[error("handle entry version {received} is not newer than {known}")]
    NotNewer {
        /// The draft's version.
        received: u64,
        /// The replaced record's version.
        known: u64,
    },
    /// The replaced record is under another name, network or index.
    #[error("the replaced handle entry is under another key")]
    SupersedesOtherKey,
    /// A library refused to sign; nothing about the input.
    #[error("internal error while signing a handle entry")]
    Internal,
}

impl From<HandleEntryError> for Gated<HandleEntryError> {
    fn from(refusal: HandleEntryError) -> Self {
        Self::Refused(refusal)
    }
}

#[cfg(test)]
mod tests;
