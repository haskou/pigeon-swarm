// SPDX-License-Identifier: AGPL-3.0-only
//! The store writer of a contact takes only the reload state that
//! `pigeon-crypto` derives from verified lists: the raw revoked-key setter is
//! not public (E0599 or E0624).
use pigeon_store::contacts::{ContactRecord, RevokedKey};

fn shrink(record: ContactRecord, revoked: Vec<RevokedKey>) {
    let _ = record.with_revoked_keys(revoked);
}

fn main() {
    let _ = shrink;
}
