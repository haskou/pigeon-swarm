// SPDX-License-Identifier: AGPL-3.0-only
//! The prepared name of a set-up attempt, what [`FactorSource::create`] makes, and
//! what a removal found (ADR 0008 sections 2.7 and 2.10; card PS-966, holder
//! SL-HOLD-PS966 H1, H2, H5 and note 5/4 item 1; card PS-967, holder SL-HOLD-PS967
//! notes 1/6 and 7/6).
//!
//! A T1 item is created only under a name that the caller has already written to
//! its durable per-profile attempt list (`pigeon-store` `KeyFiles`, card PS-967).
//! A `CreateItem` whose reply comes past the bound can still land after the adapter
//! gave up (holder F1), so the name has to be on disk before the call, where a later
//! clean-up finds it. The types carry that order:
//!
//! 1. [`FactorSource::prepare_locator`] returns a [`PreparedLocator`]: only a T1
//!    adapter of this crate makes one (no public constructor in a product build, no
//!    `Clone`, `Copy` or `Default`), so no caller can record a name of its own
//!    (holder SL-HOLD-PS967 T3);
//! 2. the durable write of that name into the attempt list consumes it and mints
//!    the one [`RecordedAttempt`] that owns the name and the borrow of the profile
//!    lock it was written under (module `key_files::attempt_list`, T1 and T5);
//! 3. [`FactorSource::create`] takes the attempt by value ([`NewKey::Stored`]),
//!    never a bare locator, stores under exactly its name, and hands it back only
//!    on success ([`Created::Stored`]); on an error it is dropped, because the
//!    record is already durable (T2). One record reaches one `create`.
//!
//! [`Removal`] tells the caller whether a record may be retired; every error keeps
//! it ([`retires_the_record`]).
//!
//! [`FactorSource::prepare_locator`]: super::FactorSource::prepare_locator
//! [`FactorSource::create`]: super::FactorSource::create

use super::{FactorSourceError, KeyLocator, RecordedAttempt, T1Value};

/// The name a T1 adapter chose for the next set-up attempt (ADR 0008 section 2.10,
/// holder SL-HOLD-PS967 T3): what the durable write of the attempt list records.
///
/// Made only by a T1 adapter of this crate (the constructor is visible inside the
/// `keystore` module alone) or, in a test build, by `Self::for_tests`. The field
/// is private and there is no `Clone`, `Copy` or `Default`, so the name recorded
/// is the name the adapter returned and no other.
pub struct PreparedLocator {
    locator: KeyLocator,
}

impl PreparedLocator {
    /// The name `locator` as the adapter prepared it. Compiled where a T1 adapter
    /// that prepares names is (the Secret Service adapter of Linux; the adapters of
    /// card PS-840 widen the `cfg`), and in this crate's tests.
    #[cfg(any(test, target_os = "linux"))]
    pub(in crate::keystore) const fn new(locator: KeyLocator) -> Self {
        Self { locator }
    }

    /// The prepared name, for a caller to inspect; it records the name by handing
    /// the whole value to the attempt list.
    #[must_use]
    pub const fn locator(&self) -> &KeyLocator {
        &self.locator
    }

    /// The name, taken by the durable write of the attempt list.
    pub(crate) fn into_locator(self) -> KeyLocator {
        self.locator
    }

    /// A prepared name made by a test double of the port. Compiled only with the
    /// `test-support` feature (and in this crate's own tests), so it does not
    /// resolve in a product build (`tools/dev/product-artifact-check.sh`).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn for_tests(locator: KeyLocator) -> Self {
        Self { locator }
    }
}

/// What [`super::FactorSource::create`] makes (ADR 0008 section 2.7, holder H1).
///
/// Two lifetimes: `'value` borrows what the caller keeps (the locator a T0 adapter
/// fills, the T1 value), `'lock` is the profile lock the recorded attempt holds,
/// so the attempt handed back outlives the borrow of the value.
pub enum NewKey<'value, 'lock> {
    /// A T0 kind: the hardware makes the key, and the adapter writes the state that
    /// finds it into the locator.
    Hardware(&'value mut KeyLocator),
    /// A T1 kind: the adapter stores `value` (made by `crypto`, section 2.7 rule 3)
    /// under exactly the name `attempt` holds, and writes no locator.
    Stored {
        /// The recorded attempt whose name the item gets, taken by value (holder
        /// SL-HOLD-PS967 T2): it comes back only in [`Created::Stored`].
        attempt: RecordedAttempt<'lock>,
        /// The value to store.
        value: &'value T1Value,
    },
}

/// What a successful [`super::FactorSource::create`] made.
#[must_use]
#[derive(Debug)]
pub enum Created<'lock> {
    /// A T0 key: the locator of [`NewKey::Hardware`] now finds it.
    Hardware,
    /// A T1 item, stored under the name of the attempt, which is handed back for the
    /// caller to write the locator and the key file from (`KeyFiles::create_t1`).
    Stored(RecordedAttempt<'lock>),
}

/// What [`super::FactorSource::remove`] found (holder H5). Every caller matches all
/// variants; the record of the attempt is retired only on [`Self::Deleted`] and
/// [`Self::AbsentFinal`].
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// The key or item was there and is deleted, or the store answered that the
    /// object is already gone.
    Deleted,
    /// The store proves there is no such key or item, and none can appear later:
    /// for T1 the name is from another boot, its store tag is a mark of this store
    /// (ADR 0008 section 2.10), and the store holds the witness of the name, so the
    /// item once landed in it (spec section 3.15.5, The witness of a name). For a T0
    /// key, a proven absence.
    AbsentFinal,
    /// The store proves there is no such item now, but one may still land or be
    /// elsewhere: the name is from this boot (a `CreateItem` may still be queued),
    /// its store tag is not a mark of this store (the item may be in another store),
    /// or the store lacks the witness of the name (it may be an older copy of the
    /// store, taken before the item landed).
    AbsentPending,
}

/// The boot a T1 name was prepared in, as [`super::boot_of_t1_name`] reads it from the
/// name (ADR 0008 section 2.10; spec section 3.15.7, the boot tag first in the name).
///
/// A `CreateItem` can land only in the boot it was sent in, so only a name of another
/// boot can be known to have no late item on its way. [`Self::Unknown`] is never read
/// as [`Self::AnotherBoot`]: a name whose boot cannot be told keeps every protection of
/// a name of this boot. Every caller matches all three variants (no wildcard arm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameBoot {
    /// The name was prepared in another boot than the one this process runs in.
    AnotherBoot,
    /// The name was prepared in the boot this process runs in.
    ThisBoot,
    /// The boot cannot be told: the name is not the canonical name of this target's
    /// T1 adapter, the boot of this process cannot be read, or the target has no T1
    /// adapter that names its boot.
    Unknown,
}

/// Whether `outcome` of a removal lets the caller retire the record of the attempt
/// (holder H5): only [`Removal::Deleted`] and [`Removal::AbsentFinal`] do; an
/// [`Removal::AbsentPending`] and every error keep it for a later clean-up.
#[must_use]
pub const fn retires_the_record(outcome: &Result<Removal, FactorSourceError>) -> bool {
    matches!(outcome, Ok(Removal::Deleted | Removal::AbsentFinal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{KeyLossReason, TemporaryReason};

    #[test]
    fn removal_retires_only_on_deleted_or_absent_final() {
        let mut rows: Vec<(Result<Removal, FactorSourceError>, bool)> = vec![
            (Ok(Removal::Deleted), true),
            (Ok(Removal::AbsentFinal), true),
            (Ok(Removal::AbsentPending), false),
            (
                Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
                false,
            ),
            (
                Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
                false,
            ),
        ];
        for reason in [
            TemporaryReason::StoreLocked,
            TemporaryReason::Busy,
            TemporaryReason::PermissionDenied,
            TemporaryReason::ServiceUnavailable,
            TemporaryReason::WrongAdapter,
            TemporaryReason::AdapterFault,
            TemporaryReason::Unclassified,
        ] {
            rows.push((Err(FactorSourceError::Temporary(reason)), false));
        }
        for (outcome, retires) in rows {
            assert_eq!(retires_the_record(&outcome), retires, "{outcome:?}");
        }
    }

    #[test]
    fn a_prepared_locator_hands_over_the_exact_prepared_name() {
        let prepared = PreparedLocator::new(KeyLocator::new(b"pigeon-swarm-t1:prepared".to_vec()));
        assert_eq!(prepared.locator().bytes(), b"pigeon-swarm-t1:prepared");
        assert_eq!(prepared.into_locator().bytes(), b"pigeon-swarm-t1:prepared");
    }
}
