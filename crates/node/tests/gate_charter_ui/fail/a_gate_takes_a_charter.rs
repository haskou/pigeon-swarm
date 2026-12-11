// SPDX-License-Identifier: AGPL-3.0-only
//! The old shape: a gate built from two sizes alone, as any module could. The constructor now
//! takes the charter of its owner first.
use std::num::NonZeroUsize;

use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_node::directory::DirectoryGate;

fn probe(limit: NonZeroUsize, queue: NonZeroUsize) {
    let _gate = VerificationGate::<DirectoryGate>::new(limit, queue);
}

fn main() {}
