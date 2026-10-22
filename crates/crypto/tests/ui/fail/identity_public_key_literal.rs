// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPublicKey;

fn main() {
    // The field is private: a value can only come from `from_serialized`.
    let _ = IdentityPublicKey([0_u8; 33]);
}
