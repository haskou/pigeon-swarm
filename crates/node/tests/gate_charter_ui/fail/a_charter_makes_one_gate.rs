// SPDX-License-Identifier: AGPL-3.0-only
//! Use after consume: `VerificationGate::new` takes the charter by value, so one charter makes
//! one gate and the stores of a node draw on one limit.
use std::num::NonZeroUsize;

use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_node::directory::{DirectoryCharter, DirectoryGate};

fn probe(charter: DirectoryCharter, limit: NonZeroUsize, queue: NonZeroUsize) {
    let _first = VerificationGate::<DirectoryGate>::new(charter, limit, queue);
    let _second = VerificationGate::<DirectoryGate>::new(charter, limit, queue);
}

fn main() {}
