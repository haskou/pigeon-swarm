// SPDX-License-Identifier: AGPL-3.0-only
//! The kept bundle of a rotation whose request got no answer yet, in memory only: a prekey step
//! that was cut there is settled by a later round (`Profile::settle_cut_step`).

use std::sync::{Mutex, MutexGuard, PoisonError};

use pigeon_core::registration::rotation_record::RotationRecord;

use crate::profile::Profile;

/// The record of the rotation whose kept bundle is on its way, one for all receivers of the open.
/// Boxed so that a profile held by a future stays small.
#[derive(Default)]
pub(in crate::profile) struct BundleOnItsWay(Box<Mutex<Option<RotationRecord>>>);

impl BundleOnItsWay {
    fn locked(&self) -> MutexGuard<'_, Option<RotationRecord>> {
        // Every write is the whole value, so a poisoned lock holds a whole one.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Profile {
    /// Notes that the kept bundle of `record` leaves now.
    pub(super) fn note_bundle_sent(&self, record: &RotationRecord) {
        *self.bundle_on_its_way.locked() = Some(record.clone());
    }

    /// Takes the note of [`Profile::note_bundle_sent`]: the code that settles the answer does, so
    /// a later round finds one only when that code never ran.
    pub(super) fn take_bundle_sent(&self) -> Option<RotationRecord> {
        self.bundle_on_its_way.locked().take()
    }
}
