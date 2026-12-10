// SPDX-License-Identifier: AGPL-3.0-only
//! A charter of another owner does not make a gate of the directory: the charter type is the
//! owner's.
use std::num::NonZeroUsize;

use pigeon_crypto::signature_gate::{GateOwner, VerificationGate};
use pigeon_node::directory::DirectoryGate;

struct Mine;
struct MyCharter;
impl GateOwner for Mine {
    type Charter = MyCharter;
}

fn probe(limit: NonZeroUsize, queue: NonZeroUsize) {
    let _gate = VerificationGate::<DirectoryGate>::new(MyCharter, limit, queue);
}

fn main() {}
