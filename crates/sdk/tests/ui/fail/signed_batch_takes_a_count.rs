// SPDX-License-Identifier: AGPL-3.0-only
//! No batch of one-time prekeys is drawn from a bare count (E0308): `signed_batch`, which
//! refill and the exits of a kept publication use, takes the `PublicationRoom` that the cap
//! arithmetic made.
use pigeon_core::{account::BatchSigner, registration::signed_batch};

fn probe(signer: &BatchSigner<'_>) {
    let _ = signed_batch(signer, b"a node", 1, &[], 7, &|_| false);
}

fn main() {}
