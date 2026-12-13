// SPDX-License-Identifier: AGPL-3.0-only
//! The store writer of a contact takes only the reload state that
//! `pigeon-crypto` derives from verified lists: the raw checkpoint setter is
//! not public (E0599 or E0624).
use pigeon_store::contacts::{ContactRecord, KeyAddedAt};

fn lower(record: ContactRecord, added_at: Vec<KeyAddedAt>) {
    let _ = record.with_checkpoint(0, 0, added_at);
}

fn main() {
    let _ = lower;
}
