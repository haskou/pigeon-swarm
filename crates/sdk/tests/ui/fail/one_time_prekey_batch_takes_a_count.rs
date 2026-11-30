// SPDX-License-Identifier: AGPL-3.0-only
//! A batch of one-time prekeys is not built from a bare count (E0308): it takes the
//! `PublicationRoom` that the cap check made.
use pigeon_core::{account::BatchSigner, registration::one_time_prekey_batch};
use pigeon_crypto::prekeys::PrivatePrekeys;

fn probe(signer: &BatchSigner<'_>, private: &mut PrivatePrekeys) {
    let _ = one_time_prekey_batch(signer, private, b"a node", 1, 7, &|_| false);
}

fn main() {}
