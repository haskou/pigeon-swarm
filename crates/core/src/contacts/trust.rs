// SPDX-License-Identifier: AGPL-3.0-only
//! The Verified and changed rules of a contact: the one pure function
//! [`decide`] (ADR 0025 section 10, "Verification"; ADR 0011 section 2.8; flow
//! F09) and the one token [`TrustVerdict`] it returns (ADR 0028 section 2.6).
//!
//! [`decide`] reads the state the store holds for one contact ([`TrustRead`])
//! and one [`TrustStep`] (a verify or a reconfirm the user typed a number for,
//! or the mark of a proven identity change). The checks run in a fixed order: 1
//! the number is of this contact ([`TrustRefusal::NotTheContact`]); 2 the state
//! allows the step ([`TrustRefusal::ReconfirmRequired`],
//! [`TrustRefusal::NotChanged`]); 3 the typed number is the safety number
//! ([`TrustRefusal::NumberMismatch`]); the safety number costs about a million
//! bytes of SHA-512, so it comes after the cheap checks. The store applies the
//! token as a compare-and-swap against the bytes it carries; the sdk loads and
//! maps the refusals. [`send_gate`] and [`accept_gate`] are the other readers of
//! the state. ADR 0011 section 2.6.7.

// Every match on a verdict or error enum lists its arms, so a new variant fails
// to compile here and is decided on.
#![deny(clippy::wildcard_enum_match_arm)]

use std::fmt;

use pigeon_crypto::{
    account::AccountId, error::CryptoError, identity_pq::PQ_PUBLIC_KEY_LEN,
    identity_records::AccountKeys, safety_number::SafetyNumber,
};

/// A public ML-DSA-87 identity key, as the contact pins it.
pub type PqKeyBytes = [u8; PQ_PUBLIC_KEY_LEN];

/// A state that no step produces and the store never holds: the default one (it
/// is no record), an acknowledged key without the verified bit, or a conflict
/// equal to the acknowledged key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the trust state is one that no writer produces")]
pub struct TrustStateMalformed;

/// The trust state of one contact that has a record: public keys only.
///
/// Never the default state (that is no record, [`TrustRead::absent`]):
/// [`TrustState::new`] refuses it, so one state has one encoding in the store.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustState {
    verified: bool,
    conflict: Option<PqKeyBytes>,
    acknowledged: Option<PqKeyBytes>,
}

impl TrustState {
    /// The state of `verified`, `conflict` (the changed identity marked) and
    /// `acknowledged` (the changed identity the user last reconfirmed).
    ///
    /// # Errors
    /// [`TrustStateMalformed`] for the default state, an acknowledged key
    /// without `verified` and a conflict equal to the acknowledged key.
    pub fn new(
        verified: bool,
        conflict: Option<&PqKeyBytes>,
        acknowledged: Option<&PqKeyBytes>,
    ) -> Result<Self, TrustStateMalformed> {
        // An unverified contact has a record only to hold a mark, and no
        // acknowledged key (that is set by a reconfirm, which verifies): the
        // default state and an acknowledged key without the verified bit are
        // both refused here.
        let unverified_beyond_a_mark = !verified && (conflict.is_none() || acknowledged.is_some());
        let conflict_is_acknowledged = conflict.is_some() && conflict == acknowledged;
        if unverified_beyond_a_mark || conflict_is_acknowledged {
            return Err(TrustStateMalformed);
        }
        Ok(Self {
            verified,
            conflict: conflict.copied(),
            acknowledged: acknowledged.copied(),
        })
    }

    /// Whether the user verified the safety number of the contact.
    #[must_use]
    pub const fn verified(&self) -> bool {
        self.verified
    }

    /// The identity key marked as a conflict, if the contact is marked changed.
    #[must_use]
    pub const fn conflict(&self) -> Option<&PqKeyBytes> {
        self.conflict.as_ref()
    }

    /// The changed identity key the user last acknowledged, if any.
    #[must_use]
    pub const fn acknowledged(&self) -> Option<&PqKeyBytes> {
        self.acknowledged.as_ref()
    }
}

/// No key byte: the keys are public but long, and a log line has no use for
/// them.
impl fmt::Debug for TrustState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustState")
            .field("verified", &self.verified)
            .field("conflict", &self.conflict.is_some())
            .field("acknowledged", &self.acknowledged.is_some())
            .finish()
    }
}

/// The bytes a record held and the state they decode to: one value, so a caller
/// cannot pair bytes with another state. They agree when the decoder that made
/// the pair is the layout of the store ([`TrustRead::stored`]).
struct Stored {
    bytes: Vec<u8>,
    state: TrustState,
}

/// The length of the record, never its bytes: the same rule as [`TrustState`].
impl fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("bytes_len", &self.bytes.len())
            .field("state", &self.state)
            .finish()
    }
}

/// What the store holds for one contact when a verdict is decided: the subject,
/// and the record bytes with the state they decode to, or no record (the
/// default state). Public data.
#[derive(Debug)]
pub struct TrustRead {
    subject: AccountId,
    stored: Option<Stored>,
}

impl TrustRead {
    /// The read of a contact with no record: unverified, not changed.
    #[must_use]
    pub const fn absent(subject: AccountId) -> Self {
        Self {
            subject,
            stored: None,
        }
    }

    /// The read of the record `bytes` of `subject`: its state is what `decode`
    /// makes of those bytes. The pair agrees only when `decode` is the layout
    /// of the store: a decoder that lies is a deliberate write of the caller,
    /// which no type here can refuse.
    ///
    /// # Errors
    /// What `decode` refuses.
    pub fn stored<E>(
        subject: AccountId,
        bytes: Vec<u8>,
        decode: impl FnOnce(&[u8]) -> Result<TrustState, E>,
    ) -> Result<Self, E> {
        let state = decode(&bytes)?;
        Ok(Self {
            subject,
            stored: Some(Stored { bytes, state }),
        })
    }

    /// The contact account the state belongs to.
    #[must_use]
    pub const fn subject(&self) -> &AccountId {
        &self.subject
    }

    /// The state of the record, `None` for a contact with no record.
    #[must_use]
    pub fn state(&self) -> Option<&TrustState> {
        self.stored.as_ref().map(|stored| &stored.state)
    }

    /// Whether a record exists for the contact.
    #[must_use]
    pub const fn is_stored(&self) -> bool {
        self.stored.is_some()
    }

    /// Whether the user verified the contact; no record is not verified.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.state().is_some_and(TrustState::verified)
    }

    /// Whether the contact is marked changed and the user has not reconfirmed
    /// it.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.state().is_some_and(|state| state.conflict.is_some())
    }

    /// The changed identity key the user last acknowledged, if any.
    #[must_use]
    pub fn acknowledged(&self) -> Option<&PqKeyBytes> {
        self.state().and_then(TrustState::acknowledged)
    }
}

/// The own keys, the keys of the contact the profile holds and the number the
/// user typed.
#[derive(Debug, Clone, Copy)]
pub struct NumberCheck<'a> {
    /// The keys of the own account.
    pub own: &'a AccountKeys,
    /// The verified keys of the stored contact, never those of a card or a
    /// record that just arrived.
    pub contact: &'a AccountKeys,
    /// What the user typed from what the other party shows.
    pub typed: &'a str,
}

/// One step of the rules; [`decide`] gives the verdict for it.
#[derive(Debug, Clone, Copy)]
pub enum TrustStep<'a> {
    /// The user verifies a contact that is not marked changed.
    Verify(NumberCheck<'a>),
    /// The user reconfirms a contact marked changed: it stays verified, the
    /// mark is cleared and the changed key is acknowledged.
    Reconfirm(NumberCheck<'a>),
    /// An identity change was proven: the contact is marked with the
    /// conflicting key; the Verified bit and the acknowledged key are kept.
    Mark(&'a PqKeyBytes),
}

/// Why no verdict was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrustRefusal {
    /// The keys the number is computed from are not those of the contact read.
    #[error("the keys are not those of the contact the state belongs to")]
    NotTheContact,
    /// A verify of a contact marked changed: the user reconfirms.
    #[error("the contact is marked changed and needs a reconfirm")]
    ReconfirmRequired,
    /// A reconfirm of a contact that is not marked changed.
    #[error("the contact is not marked changed")]
    NotChanged,
    /// The typed number is not the safety number. Carries no digit.
    #[error("the typed number is not the safety number")]
    NumberMismatch,
    /// The safety number could not be derived.
    #[error("the safety number could not be derived")]
    Number(#[source] CryptoError),
    /// The step would produce a state that no writer produces.
    #[error("the step would make a state that no writer produces")]
    Malformed(#[source] TrustStateMalformed),
}

/// What a verdict does to the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The contact becomes verified.
    Verify,
    /// The mark is cleared, the contact stays verified and the changed key is
    /// acknowledged.
    Reconfirm,
    /// The contact is marked changed.
    Mark,
    /// The contact is already verified: nothing is written.
    Unchanged,
}

/// The decision of [`decide`]: the one token the store applies, as a
/// compare-and-swap against the bytes it was decided from, to the record of its
/// subject.
///
/// Private fields, no public constructor, no `Default`, `Clone` or
/// `Deserialize`, consumed by the store: only [`decide`] makes one, and one
/// verdict writes at most once.
#[must_use = "a verdict is applied by the store or dropped; it decides nothing by itself"]
pub struct TrustVerdict {
    subject: AccountId,
    read: Option<Vec<u8>>,
    transition: Transition,
    next: Option<TrustState>,
}

impl TrustVerdict {
    /// The contact account whose record the verdict is for.
    #[must_use]
    pub const fn subject(&self) -> &AccountId {
        &self.subject
    }

    /// The bytes the verdict was decided from (`None`: the record was absent);
    /// the store writes only while the record still holds them.
    #[must_use]
    pub fn read_bytes(&self) -> Option<&[u8]> {
        self.read.as_deref()
    }

    /// What the verdict does.
    #[must_use]
    pub const fn transition(&self) -> Transition {
        self.transition
    }

    /// The state to write, `None` when the transition writes nothing.
    #[must_use]
    pub const fn next_state(&self) -> Option<&TrustState> {
        self.next.as_ref()
    }
}

/// The length of the bytes read, never the bytes: the same rule as
/// [`TrustState`].
impl fmt::Debug for TrustVerdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustVerdict")
            .field("subject", &self.subject)
            .field("read_len", &self.read.as_ref().map(Vec::len))
            .field("transition", &self.transition)
            .field("next", &self.next)
            .finish()
    }
}

/// What the trust state of a contact lets a send to it do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendGate {
    /// No identity change is marked: the send goes on.
    Clear,
    /// The contact is marked changed and never verified: the send goes on with
    /// a warning.
    Warn,
}

impl SendGate {
    /// Whether a send through this gate carries the warning of spec section
    /// 3.2.
    #[must_use]
    pub const fn warns(self) -> bool {
        match self {
            Self::Warn => true,
            Self::Clear => false,
        }
    }
}

/// A verified contact marked changed gets no send until the user reconfirms
/// (ADR 0025 section 10, "Verification").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the contact is verified and its identity changed")]
pub struct VerifiedIdentityChanged;

/// The gate of a send to the contact of `read`: reads the state only, no hash,
/// no safety number.
///
/// # Errors
/// [`VerifiedIdentityChanged`] for a verified contact marked changed.
pub fn send_gate(read: &TrustRead) -> Result<SendGate, VerifiedIdentityChanged> {
    match (read.changed(), read.verified()) {
        (false, _) => Ok(SendGate::Clear),
        (true, false) => Ok(SendGate::Warn),
        (true, true) => Err(VerifiedIdentityChanged),
    }
}

/// An account marked changed that is no accepted correspondent does not become
/// one until the user reconfirms its safety number (ADR 0025 section 10,
/// "Verification").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the identity of the account changed before it was accepted")]
pub struct ChangedIdentityNotAccepted;

/// Whether the account of `read` may become an accepted correspondent, or stay
/// one (`correspondent`: it is one already). An account that is marked changed
/// is not accepted, verified or not; one that was accepted before the mark
/// keeps the gate of a send ([`send_gate`]). Reads the state only.
///
/// # Errors
/// [`ChangedIdentityNotAccepted`] for an account marked changed that is no
/// accepted correspondent.
pub fn accept_gate(
    correspondent: bool,
    read: &TrustRead,
) -> Result<(), ChangedIdentityNotAccepted> {
    if read.changed() && !correspondent {
        return Err(ChangedIdentityNotAccepted);
    }
    Ok(())
}

/// The verdict of `step` on the contact `read` (module documentation for the
/// order of checks).
///
/// # Errors
/// The [`TrustRefusal`] of the first check that fails.
pub fn decide(read: &TrustRead, step: TrustStep<'_>) -> Result<TrustVerdict, TrustRefusal> {
    let (transition, next) = match step {
        TrustStep::Verify(number) => verified(read, &number)?,
        TrustStep::Reconfirm(number) => reconfirmed(read, &number)?,
        TrustStep::Mark(key) => (Transition::Mark, Some(marked(read, key)?)),
    };
    Ok(TrustVerdict {
        subject: read.subject,
        read: read.stored.as_ref().map(|stored| stored.bytes.clone()),
        transition,
        next,
    })
}

type Decided = (Transition, Option<TrustState>);

fn verified(read: &TrustRead, number: &NumberCheck<'_>) -> Result<Decided, TrustRefusal> {
    ensure_contact(read, number)?;
    if read.changed() {
        return Err(TrustRefusal::ReconfirmRequired);
    }
    check_number(number)?;
    if read.verified() {
        return Ok((Transition::Unchanged, None));
    }
    // A contact that is neither verified nor changed has no record, so no key
    // is kept.
    let next = TrustState::new(true, None, None).map_err(TrustRefusal::Malformed)?;
    Ok((Transition::Verify, Some(next)))
}

fn reconfirmed(read: &TrustRead, number: &NumberCheck<'_>) -> Result<Decided, TrustRefusal> {
    ensure_contact(read, number)?;
    let Some(changed_key) = read.state().and_then(TrustState::conflict) else {
        return Err(TrustRefusal::NotChanged);
    };
    check_number(number)?;
    let next = TrustState::new(true, None, Some(changed_key)).map_err(TrustRefusal::Malformed)?;
    Ok((Transition::Reconfirm, Some(next)))
}

fn marked(read: &TrustRead, key: &PqKeyBytes) -> Result<TrustState, TrustRefusal> {
    TrustState::new(read.verified(), Some(key), read.acknowledged())
        .map_err(TrustRefusal::Malformed)
}

/// Check 1: the number is the one of the contact whose state was read.
fn ensure_contact(read: &TrustRead, number: &NumberCheck<'_>) -> Result<(), TrustRefusal> {
    if number.contact.account_id() == read.subject() {
        Ok(())
    } else {
        Err(TrustRefusal::NotTheContact)
    }
}

/// Check 3: the typed number is the safety number of the own account and the
/// contact, compared only through `SafetyNumber::matches_typed`, never by
/// comparing digits.
fn check_number(number: &NumberCheck<'_>) -> Result<(), TrustRefusal> {
    let safety = SafetyNumber::between(number.own, number.contact).map_err(TrustRefusal::Number)?;
    if safety.matches_typed(number.typed) {
        Ok(())
    } else {
        Err(TrustRefusal::NumberMismatch)
    }
}

#[cfg(test)]
mod tests;
