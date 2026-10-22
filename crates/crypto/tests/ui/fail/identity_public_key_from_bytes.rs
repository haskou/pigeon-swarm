// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPublicKey;

fn main() {
    let bytes = [0_u8; 33];
    let _ = IdentityPublicKey::from(&bytes[..]);
}
