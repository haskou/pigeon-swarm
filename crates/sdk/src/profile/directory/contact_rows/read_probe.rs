// SPDX-License-Identifier: AGPL-3.0-only
//! A counter of the reads of contact records and of held profiles, for the tests that prove one
//! read of each for one row of the contact list. Every read that can give a row its names counts
//! here. The counts are per thread, because the tests of one process run on several threads.

use std::cell::Cell;

thread_local! {
    static READS: Cell<Reads> = const { Cell::new(Reads { contact_records: 0, held_profiles: 0 }) };
}

/// The reads of this thread since the last [`take`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reads {
    pub(crate) contact_records: usize,
    pub(crate) held_profiles: usize,
}

/// Counts one read of a contact record.
pub(crate) fn count_contact_record() {
    let mut reads = READS.get();
    reads.contact_records += 1;
    READS.set(reads);
}

/// Counts one read of the profile held for a contact.
pub(crate) fn count_held_profile() {
    let mut reads = READS.get();
    reads.held_profiles += 1;
    READS.set(reads);
}

/// The reads of this thread since the last call, which starts a new count.
pub(crate) fn take() -> Reads {
    READS.take()
}
