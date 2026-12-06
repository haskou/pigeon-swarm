// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shape: `decide` makes the verdict and the accessors read it. The control of
//! the `trust_verdict_*` failures.
use pigeon_core::contacts::trust::{PqKeyBytes, TrustRead, TrustStep, decide};
use pigeon_crypto::account::AccountId;

fn probe(subject: AccountId, key: &PqKeyBytes) {
    let read = TrustRead::absent(subject);
    if let Ok(verdict) = decide(&read, TrustStep::Mark(key)) {
        let _ = (
            verdict.subject(),
            verdict.read_bytes(),
            verdict.transition(),
            verdict.next_state(),
        );
    }
}

fn main() {}
