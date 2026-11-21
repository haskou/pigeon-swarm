// SPDX-License-Identifier: AGPL-3.0-only
//! One proof records one address: `VerifiedListFetch` is not `Clone`, so a
//! proof cannot be copied to mark a second address (ADR 0002 section 2.10).
use pigeon_sdk::profile::VerifiedListFetch;

fn probe(proof: VerifiedListFetch) -> (VerifiedListFetch, VerifiedListFetch) {
    (proof.clone(), proof)
}

fn main() {}
