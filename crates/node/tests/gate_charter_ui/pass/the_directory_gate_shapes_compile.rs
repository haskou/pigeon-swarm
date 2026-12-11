// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes, the control of every case in `fail/`: a held `NodeGate` lends slots,
//! and an owner type of its own builds a gate of its own type, so the failures above are the
//! charter and the owner type, not the trait or the sizes.
use std::num::NonZeroUsize;

use pigeon_crypto::signature_gate::{GateOwner, VerificationGate};
use pigeon_node::directory::NodeGate;

struct Mine;
struct MyCharter;
impl GateOwner for Mine {
    type Charter = MyCharter;
}

fn lend(gate: &NodeGate) {
    let _slot = gate.slot();
}

fn own(limit: NonZeroUsize, queue: NonZeroUsize) -> VerificationGate<Mine> {
    VerificationGate::<Mine>::new(MyCharter, limit, queue)
}

fn main() {
    let _ = lend;
    let _ = own;
}
