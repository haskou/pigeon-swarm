// SPDX-License-Identifier: AGPL-3.0-only
// The key pair type reached as the associated type of a libsignal trait,
// never spelled by its own name.
use libsignal_protocol::{GenericSignedPreKey, KyberPreKeyRecord};

fn size() -> usize {
    size_of::<<KyberPreKeyRecord as GenericSignedPreKey>::KeyPair>()
}

fn main() {
    let _ = size();
}
