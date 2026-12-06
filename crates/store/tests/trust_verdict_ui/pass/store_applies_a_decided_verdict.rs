// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: the store loads a read, `decide` makes the verdict and the store applies
//! it. The control of the `store_cannot_make_a_trust_verdict` and `trust_verdict_applied_twice`
//! failures.
use pigeon_core::contacts::trust::{PqKeyBytes, TrustStep, decide};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    correspondents::trust::{apply, load},
    database::Database,
};

fn probe(database: &Database, account: &AccountId, key: &PqKeyBytes) {
    if let Ok(read) = load(database, account) {
        if let Ok(verdict) = decide(&read, TrustStep::Mark(key)) {
            let _ = apply(database, verdict);
        }
    }
}

fn main() {}
