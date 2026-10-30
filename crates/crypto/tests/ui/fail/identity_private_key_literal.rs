// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn main() {
    // The field is private: a value can only come from the canonical parser or
    // from a key the crate generated (PS-785).
    let _ = IdentityPrivateKey([0_u8; 32]);
}
