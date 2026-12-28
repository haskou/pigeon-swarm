// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmed remove-anyway of the attempt list (spec section 3.15.7, "Remove anyway"; ADR
//! 0008 section 3, the rows that close the residuals R4).
//!
//! An entry stays until the credential store proves its item gone. A call the user confirmed lets
//! an entry go only when its origin is `0x01`, its name is of another boot, no locator of kind
//! `0x10` names it, and the store, asked once, answered `AbsentPending` or
//! `Temporary(ServiceUnavailable)`. A superseded name (`0x02`), a name of this boot or of a boot
//! that cannot be told, and a name a locator holds are never dropped; when a rule is unclear the
//! entry is kept. Under the profile lock, in order: the lock of another database is refused, a
//! source other than `os-keychain` is refused, a malformed or oversized list is refused with
//! nothing asked, the `0x10` locator is read, every other entry is asked once, then write A
//! (retirements) and write B (drops) through `FileSystem::retire_attempts` and
//! `FileSystem::remove_attempts_anyway`; a failure of A leaves the list byte for byte. Bound: at
//! most 8 entries within 10 s each (spec section 3.15.5), so at most 80 s of store time. The steps
//! and reasons: ADR 0008 section 2.10, "Remove anyway".

use std::io;

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{AttemptEntry, AttemptOrigin, RemoveAnywayError, SiblingFile};
use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, KeyLocator, NameBoot, Removal, TemporaryReason,
    boot_of_t1_name, retires_the_record,
};
use pigeon_platform::profile_lock::ProfileLock;

use super::KeyFiles;
use crate::error::{KeyFileError, StoreError};

/// The confirmation of the user that a remove-anyway may forget attempts: the one
/// thing [`KeyFiles::remove_anyway`] takes besides the lock and the store.
///
/// Zero-sized, with a private field: no other crate builds one by a literal, and
/// it has no `Clone`, `Copy`, `Default`, `Debug`, `Display` or `Serialize`, so a
/// confirmation is never copied, defaulted, shown or stored. Each call consumes
/// one. Its one constructor is [`Self::confirmed_by_the_user`], to be called only
/// where the user confirmed the removal.
pub struct RemoveAnywayConfirmation {
    _confirmed_by_the_user: (),
}

impl RemoveAnywayConfirmation {
    /// The confirmation, made where the user confirmed, for one call of
    /// [`KeyFiles::remove_anyway`].
    #[must_use]
    pub const fn confirmed_by_the_user(_charter: &KeyProtectionCharter) -> Self {
        Self::confirmed_by_the_user_ungated()
    }

    /// [`Self::confirmed_by_the_user`] without the charter, for the code of this crate and its unit tests.
    #[must_use]
    pub(crate) const fn confirmed_by_the_user_ungated() -> Self {
        Self {
            _confirmed_by_the_user: (),
        }
    }
}

/// What one [`KeyFiles::remove_anyway`] did with each entry of the list. Counts
/// only: no name, no path. Every entry is counted once.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemoveAnywayReport {
    /// Entries retired by the normal rule, after `Deleted` or `AbsentFinal`.
    pub retired: usize,
    /// Attempts of another boot dropped although their store did not answer.
    pub dropped: usize,
    /// Attempts of another boot kept because a store that is there answered.
    pub kept_answering: usize,
    /// Attempts of another boot kept because the adapter answered a fault.
    pub kept_adapter_fault: usize,
    /// Attempts of this boot, kept: their item may still land.
    pub kept_this_boot: usize,
    /// Attempts whose boot cannot be told, kept as if of this boot.
    pub kept_unknown_boot: usize,
    /// Superseded names (`0x02`), kept: they may have protected a durable wrap.
    pub kept_superseded: usize,
    /// Entries the locator of kind `0x10` names, kept and not asked.
    pub kept_named_by_the_locator: usize,
}

/// Where an entry stands before its store is asked (steps 4 and 5 of the module
/// documentation). Only [`Standing::Candidate`] can be dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The locator of kind `0x10` names it: never asked, never dropped.
    NamedByTheLocator,
    /// Origin `0x02`: asked, retired only by the normal rule.
    Superseded,
    /// An attempt of this boot: asked, retired only by the normal rule.
    OfThisBoot,
    /// An attempt whose boot cannot be told: as one of this boot.
    OfAnUnknownBoot,
    /// An attempt of another boot that no locator names: dropped when its store
    /// cannot answer.
    Candidate,
}

/// What became of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Retired,
    Dropped,
    KeptAnswering,
    KeptAdapterFault,
    KeptThisBoot,
    KeptUnknownBoot,
    KeptSuperseded,
    KeptNamedByTheLocator,
}

impl RemoveAnywayReport {
    /// Counts one entry under its verdict.
    fn count(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Retired => self.retired += 1,
            Verdict::Dropped => self.dropped += 1,
            Verdict::KeptAnswering => self.kept_answering += 1,
            Verdict::KeptAdapterFault => self.kept_adapter_fault += 1,
            Verdict::KeptThisBoot => self.kept_this_boot += 1,
            Verdict::KeptUnknownBoot => self.kept_unknown_boot += 1,
            Verdict::KeptSuperseded => self.kept_superseded += 1,
            Verdict::KeptNamedByTheLocator => self.kept_named_by_the_locator += 1,
        }
    }
}

impl KeyFiles<'_> {
    /// Forgets the unanswered `0x01` attempts of another boot that no locator
    /// names, after the user confirmed, by the order of the module documentation;
    /// every other entry is retired by the normal rule or kept.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation;
    /// [`KeyFileError::KindMismatch`] before any read when `source` is not of kind
    /// `os-keychain`; [`KeyFileError::AttemptListMalformed`] with nothing asked;
    /// [`KeyFileError::LocatorUnusable`] or [`StoreError::Io`] for the locator of
    /// kind `0x10`, with nothing asked; [`StoreError::Io`] when write A fails, the
    /// list then byte for byte; for a refused write B, with write A standing and
    /// every entry of the drop kept, [`KeyFileError::AttemptListMalformed`] for a
    /// malformed list, [`StoreError::Io`] of its kind for an I/O failure (of kind
    /// `Unsupported` from a file system without the writer) and of kind
    /// `InvalidInput` for any other refusal.
    pub fn remove_anyway(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
        confirmation: RemoveAnywayConfirmation,
        _charter: &KeyProtectionCharter,
    ) -> Result<RemoveAnywayReport, StoreError> {
        self.remove_anyway_ungated(lock, source, confirmation)
    }

    /// [`Self::remove_anyway`] without the charter, for the code of this crate and its unit tests.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the confirmation is taken by value so that each call spends one confirmation of the user"
    )]
    pub(crate) fn remove_anyway_ungated(
        &self,
        lock: &mut ProfileLock,
        source: &dyn FactorSource,
        confirmation: RemoveAnywayConfirmation,
    ) -> Result<RemoveAnywayReport, StoreError> {
        // One confirmation of the user is one call: it is spent here.
        let RemoveAnywayConfirmation {
            _confirmed_by_the_user: (),
        } = confirmation;
        self.refuse_the_lock_of_another_database(lock)?;
        if source.kind() != FactorKind::OsKeychain {
            return Err(StoreError::KeyFile(KeyFileError::KindMismatch));
        }
        let Some(list) = self.read_attempt_list()? else {
            return Ok(RemoveAnywayReport::default());
        };
        let held = self.name_held_by_the_t1_locator()?;
        let mut report = RemoveAnywayReport::default();
        let mut retired = Vec::new();
        let mut dropped = Vec::new();
        for entry in list.entries() {
            let standing = standing_of(entry, held.as_ref());
            let verdict = if standing == Standing::NamedByTheLocator {
                Verdict::KeptNamedByTheLocator
            } else {
                verdict_of(standing, source.remove(entry.name()))
            };
            report.count(verdict);
            match verdict {
                Verdict::Retired => retired.push(entry.name().clone()),
                Verdict::Dropped => dropped.push(entry.name().clone()),
                Verdict::KeptAnswering
                | Verdict::KeptAdapterFault
                | Verdict::KeptThisBoot
                | Verdict::KeptUnknownBoot
                | Verdict::KeptSuperseded
                | Verdict::KeptNamedByTheLocator => {}
            }
        }
        if !retired.is_empty() {
            self.files
                .retire_attempts(lock.sibling_target(SiblingFile::AttemptList), &retired)?;
        }
        if !dropped.is_empty() {
            self.files
                .remove_attempts_anyway(lock.sibling_target(SiblingFile::AttemptList), &dropped)
                .map_err(store_error_of_a_drop)?;
        }
        Ok(report)
    }

    /// How many entries a [`KeyFiles::remove_anyway`] could drop now: steps 1, 3
    /// and 4 of the module documentation, then the entries that stand as
    /// candidates. Asks no store and writes nothing; advisory, since the answers
    /// of the store decide.
    ///
    /// # Errors
    ///
    /// [`KeyFileError::LockOfAnotherDatabase`] before any file operation;
    /// [`KeyFileError::AttemptListMalformed`]; [`KeyFileError::LocatorUnusable`]
    /// or [`StoreError::Io`] for the locator of kind `0x10`; [`StoreError::Io`]
    /// when the list cannot be read.
    pub fn remove_anyway_preview(
        &self,
        lock: &mut ProfileLock,
        _charter: &KeyProtectionCharter,
    ) -> Result<usize, StoreError> {
        self.remove_anyway_preview_ungated(lock)
    }

    /// [`Self::remove_anyway_preview`] without the charter, for the code of this crate and its unit tests.
    pub(crate) fn remove_anyway_preview_ungated(
        &self,
        lock: &mut ProfileLock,
    ) -> Result<usize, StoreError> {
        self.refuse_the_lock_of_another_database(lock)?;
        let Some(list) = self.read_attempt_list()? else {
            return Ok(0);
        };
        let held = self.name_held_by_the_t1_locator()?;
        Ok(list
            .entries()
            .iter()
            .filter(|entry| is_a_candidate(entry, held.as_ref()))
            .count())
    }

    /// Step 4: the payload of the locator of kind `0x10`, `None` with no file.
    fn name_held_by_the_t1_locator(&self) -> Result<Option<KeyLocator>, StoreError> {
        Ok(self
            .read_the_t1_locator()?
            .map(|locator| KeyLocator::new(locator.payload().to_vec())))
    }
}

/// The one rule that tells where an entry stands, for the call and its preview:
/// the locator first, then the origin, then the boot of the name. `held` is the
/// payload of the locator of kind `0x10`, if any.
fn standing_of(entry: &AttemptEntry, held: Option<&KeyLocator>) -> Standing {
    if held == Some(entry.name()) {
        return Standing::NamedByTheLocator;
    }
    if entry.origin() == AttemptOrigin::SupersededLiveName {
        return Standing::Superseded;
    }
    match boot_of_t1_name(entry.name()) {
        NameBoot::AnotherBoot => Standing::Candidate,
        NameBoot::ThisBoot => Standing::OfThisBoot,
        NameBoot::Unknown => Standing::OfAnUnknownBoot,
    }
}

/// Whether a call could drop `entry`: an attempt of another boot that no locator
/// names (the preview's count).
fn is_a_candidate(entry: &AttemptEntry, held: Option<&KeyLocator>) -> bool {
    standing_of(entry, held) == Standing::Candidate
}

/// The verdict of an entry that was asked, from its standing and the answer: the
/// normal retire rule first, for every standing; then only a candidate can go.
fn verdict_of(standing: Standing, answer: Result<Removal, FactorSourceError>) -> Verdict {
    if retires_the_record(&answer) {
        return Verdict::Retired;
    }
    match standing {
        Standing::NamedByTheLocator => Verdict::KeptNamedByTheLocator,
        Standing::Superseded => Verdict::KeptSuperseded,
        Standing::OfThisBoot => Verdict::KeptThisBoot,
        Standing::OfAnUnknownBoot => Verdict::KeptUnknownBoot,
        Standing::Candidate => verdict_of_an_unretired_candidate(answer),
    }
}

/// A candidate the store did not retire goes only on the two answers that show no
/// store holding its item: `AbsentPending` (for a name of another boot, the store
/// that answered lacks the mark of its tag or the witness of the name) and
/// `Temporary(ServiceUnavailable)` (no bus, or no Secret Service at the first call).
/// An adapter fault is kept apart; every other answer comes from a store that is
/// there and may hold the item (`ServiceInterrupted`, a store that was reached and
/// did not finish, spec section 3.15.5 Bounds; `StoreLocked`, `Busy`,
/// `PermissionDenied`, `WrongAdapter`, `AnotherStore`, `Unclassified`, `KeyLost`,
/// and any reason added later), so it is kept.
#[expect(
    clippy::match_same_arms,
    reason = "one arm per answer that lets an attempt go, so that each is its own rule to test"
)]
const fn verdict_of_an_unretired_candidate(answer: Result<Removal, FactorSourceError>) -> Verdict {
    match answer {
        Ok(Removal::AbsentPending) => Verdict::Dropped,
        Err(FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable)) => Verdict::Dropped,
        Err(FactorSourceError::Temporary(TemporaryReason::AdapterFault)) => {
            Verdict::KeptAdapterFault
        }
        _ => Verdict::KeptAnswering,
    }
}

/// The store error of a refused write B. A malformed list is the list's own error;
/// a target of another file, a superseded or an unlisted name is a defect of the
/// caller, since it read the same list under the same lock.
const fn store_error_of_a_drop(error: RemoveAnywayError) -> StoreError {
    match error {
        RemoveAnywayError::Malformed => StoreError::KeyFile(KeyFileError::AttemptListMalformed),
        RemoveAnywayError::WrongTarget
        | RemoveAnywayError::Superseded
        | RemoveAnywayError::NotListed => StoreError::Io(io::ErrorKind::InvalidInput),
        RemoveAnywayError::Io(kind) => StoreError::Io(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AnotherStore` is the answer of a read; a removal in such a store answers
    /// `AbsentPending`, which drops the candidate (ADR 0008 sections 2.7 and 2.10).
    /// The reason itself keeps a candidate as answering, as every reason the rule
    /// does not name.
    #[test]
    fn a_candidate_whose_store_lacks_the_mark_of_its_tag_is_kept_as_answering() {
        let another_store = Err(FactorSourceError::Temporary(TemporaryReason::AnotherStore));
        assert_eq!(
            verdict_of(Standing::Candidate, another_store),
            Verdict::KeptAnswering
        );
        assert_eq!(
            verdict_of(Standing::Candidate, Ok(Removal::AbsentPending)),
            Verdict::Dropped
        );
    }
}
