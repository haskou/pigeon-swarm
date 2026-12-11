// SPDX-License-Identifier: AGPL-3.0-only
// The key pair type only as the projection `R::KeyPair` of a bound generic:
// nothing spelled, no call.
use libsignal_protocol::{GenericSignedPreKey, KyberPreKeyRecord};

fn count<R: GenericSignedPreKey>() -> usize {
    size_of::<R::KeyPair>()
}

fn inferred_node_args() -> usize {
    count::<KyberPreKeyRecord>()
}

fn main() {
    let _ = inferred_node_args();
}
