// SPDX-License-Identifier: AGPL-3.0-only
//! The store writer of a contact takes only the reload state that
//! `pigeon-crypto` derives from verified lists: the raw reload guard setter is
//! not public (E0599 or E0624).
use pigeon_store::contacts::{ContactRecord, ReloadPair};

fn unpin(record: ContactRecord, allowed: Vec<ReloadPair>, pinned: Vec<ReloadPair>) {
    let _ = record.with_reload_guard(allowed, pinned);
}

fn main() {
    let _ = unpin;
}
