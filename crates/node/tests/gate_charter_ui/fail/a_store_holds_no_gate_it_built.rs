// SPDX-License-Identifier: AGPL-3.0-only
//! A store that built its own gate cannot hold it: every record store of the node takes a
//! `NodeGate`, the gate of the directory, and a gate of any other owner is another type.
use std::{num::NonZeroUsize, sync::Arc};

use pigeon_crypto::signature_gate::{GateOwner, VerificationGate};
use pigeon_node::directory::NodeGate;

struct Mine;
struct MyCharter;
impl GateOwner for Mine {
    type Charter = MyCharter;
}

fn probe(limit: NonZeroUsize, queue: NonZeroUsize) {
    let _gate: NodeGate = Arc::new(VerificationGate::<Mine>::new(MyCharter, limit, queue));
}

fn main() {}
