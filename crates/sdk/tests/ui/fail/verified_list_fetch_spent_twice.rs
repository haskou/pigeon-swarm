// SPDX-License-Identifier: AGPL-3.0-only
//! One proof records one address: it is consumed by value and is not `Copy`,
//! so a second use of the same proof is a use of a moved value and does not
//! compile (ADR 0002 section 2.10). The crate spends it into the address it
//! stands for; no conversion out of it is public.
use pigeon_sdk::profile::VerifiedListFetch;

fn probe(proof: VerifiedListFetch) {
    drop(proof);
    drop(proof);
}

fn main() {}
