// SPDX-License-Identifier: AGPL-3.0-only
//! The pure verdicts of the store mark, the mark window and the witness of a name, one
//! implementation for the T1 adapters of Linux and macOS (ADR 0008 sections 2.7 and 2.10; spec
//! section 3.15.5, Prepare and the store mark, The witness of a name). A restored, reset or
//! replaced store is the provider swap of either platform: it proves a T1 item absent though the
//! item sits in another state of the store, so an absence counts only where the mark and the
//! witness of the name are, and an answer that returns or retires something stands only when
//! the mark read at both ends of its operation agrees.
//!
//! Each adapter reads the store its own way and hands the counts and replies here; the answers
//! are [`FactorSourceError`] values, which the Linux adapter wraps as
//! `BusFailure::Answered`.

use crate::keystore::{FactorSourceError, KeyLossReason, Removal, TemporaryReason};

const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);

/// The most marks a store may hold before `prepare` refuses (spec section 3.15.5, Prepare and
/// the store mark). Derived from the five call bounds of an operation (spec section 3.15.5,
/// Bounds): the handshake or the status read and the mark search leave three calls to read the
/// tags of the marks. The Linux store-mark test pins it to the deadline.
pub(super) const STORE_MARK_CAP: usize = 3;

/// The counts of the mark search, checked before any mark is read: more than
/// [`STORE_MARK_CAP`] in all is unclassified, marks only in the locked list are store locked.
pub(super) const fn check_mark_counts(
    unlocked: usize,
    locked: usize,
) -> Result<(), FactorSourceError> {
    if unlocked.saturating_add(locked) > STORE_MARK_CAP {
        return Err(UNCLASSIFIED);
    }
    if unlocked == 0 && locked > 0 {
        return Err(STORE_LOCKED);
    }
    Ok(())
}

/// The answer of the exact mark search: here when unlocked; only locked is the answer the user
/// can act on; nowhere is not here.
pub(super) const fn presence_of_a_mark(
    unlocked: usize,
    locked: usize,
) -> Result<bool, FactorSourceError> {
    match (unlocked, locked) {
        (0, 0) => Ok(false),
        (0, _) => Err(STORE_LOCKED),
        _ => Ok(true),
    }
}

/// The answer of `create` once the opening mark read said whether the mark of its name is here
/// (spec section 3.15.5, Create): an item never lands under a name prepared in another store,
/// so a mark that is not here is unclassified and nothing is created.
pub(super) const fn mark_required(here: bool) -> Result<(), FactorSourceError> {
    if here { Ok(()) } else { Err(UNCLASSIFIED) }
}

/// Whether a proven absence of the item of a name counts (spec section 3.15.5, The witness of a
/// name): only in the store that holds the mark of the name (`prepared_here`) and the witness of
/// the name (`witness_here`). Anywhere else the item may still be in another store, or in a
/// newer state of this one.
pub(super) const fn a_proven_absence_counts(prepared_here: bool, witness_here: bool) -> bool {
    prepared_here && witness_here
}

/// The answer of a read whose item the store proved absent: key loss only when the absence
/// counts ([`a_proven_absence_counts`]). A name whose store tag is not a mark here was prepared
/// in another store, which may still hold the item: `AnotherStore`, whatever the witness. A
/// store with the mark and without the witness may be a copy taken before the item landed:
/// unclassified (ADR 0008 section 3, row R-A). Both are temporary, never a restore.
pub(super) const fn read_answer_on_proven_absence(
    prepared_here: bool,
    witness_here: bool,
) -> FactorSourceError {
    if !prepared_here {
        return FactorSourceError::Temporary(TemporaryReason::AnotherStore);
    }
    if a_proven_absence_counts(prepared_here, witness_here) {
        FactorSourceError::KeyLost(KeyLossReason::KeyMissing)
    } else {
        UNCLASSIFIED
    }
}

/// What a proven absence means for the record of the attempt: final only when no create of the
/// name can still land (it was prepared in another boot) and the absence counts
/// ([`a_proven_absence_counts`]). Anything else may still appear: pending.
pub(super) const fn removal_on_proven_absence(
    from_this_boot: bool,
    prepared_here: bool,
    witness_here: bool,
) -> Removal {
    if !from_this_boot && a_proven_absence_counts(prepared_here, witness_here) {
        Removal::AbsentFinal
    } else {
        Removal::AbsentPending
    }
}

/// The reply of the exact mark search of one store tag, as each adapter reads it. Two replies
/// are equal only when they list the same entries in the same lists.
pub(super) trait MarkRead: PartialEq {
    /// Whether the mark is here: `true` when unlocked, `false` when nowhere.
    ///
    /// # Errors
    ///
    /// `Temporary(StoreLocked)` when the mark is listed only locked.
    fn presence(&self) -> Result<bool, FactorSourceError>;
}

/// The verdict on the two mark reads of one operation (spec section 3.15.5, The bus; ADR 0008
/// section 3).
///
/// # Errors
///
/// `Temporary(StoreLocked)` when either reply holds the mark only locked, checked before the
/// compare; `Temporary(Unclassified)` when the replies differ.
pub(super) fn verdict_of_the_window<Reply: MarkRead>(
    opening: &Reply,
    closing: &Reply,
) -> Result<(), FactorSourceError> {
    opening.presence()?;
    closing.presence()?;
    if opening == closing {
        Ok(())
    } else {
        Err(UNCLASSIFIED)
    }
}

/// A failure of an adapter operation, as far as the mark window needs to know it.
pub(super) trait WindowFailure {
    /// Whether the failure is a key loss, an answer that retires something.
    fn is_key_loss(&self) -> bool;
}

/// Whether `answer` takes the closing mark read: a returned value or removal and a key loss do,
/// since they return or retire something; every other failure already keeps the record and
/// writes nothing.
pub(super) fn takes_the_closing_read<Answer, Failure: WindowFailure>(
    answer: &Result<Answer, Failure>,
) -> bool {
    match answer {
        Ok(_) => true,
        Err(failure) => failure.is_key_loss(),
    }
}

#[cfg(test)]
mod tests;
