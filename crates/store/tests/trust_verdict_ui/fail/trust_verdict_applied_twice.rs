// SPDX-License-Identifier: AGPL-3.0-only
//! A `TrustVerdict` is consumed by `apply`: one decision is one write, a second write needs a
//! new read and a new decision.
use pigeon_core::contacts::trust::TrustVerdict;
use pigeon_store::{correspondents::trust::apply, database::Database};

fn probe(database: &Database, verdict: TrustVerdict) {
    let _ = apply(database, verdict);
    let _ = apply(database, verdict);
}

fn main() {}
