// SPDX-License-Identifier: AGPL-3.0-only
//! The store cannot build a `TrustVerdict` for a record it wants to write: the fields are
//! private to `pigeon_core::contacts::trust`, so a write exists only for a decided verdict.
use pigeon_core::contacts::trust::{Transition, TrustVerdict};
use pigeon_crypto::account::AccountId;
use pigeon_store::{correspondents::trust::apply, database::Database};

fn probe(database: &Database, subject: AccountId) {
    let verdict = TrustVerdict {
        subject,
        read: None,
        transition: Transition::Verify,
        next: None,
    };
    let _ = apply(database, verdict);
}

fn main() {}
