// SPDX-License-Identifier: AGPL-3.0-only
// The history root is not the identity key seed (twin:
// `seed_purpose_twins::each_output_has_its_own_type`).
use pigeon_crypto_primitives::seed::{self, IdentityKeySeed};

fn wants_identity(_: IdentityKeySeed) {}

fn crossed(seed_bytes: &[u8; 64]) {
    if let Ok(root) = seed::history_root_v1(seed_bytes) {
        wants_identity(root);
    }
}

fn main() {
    let _ = crossed;
}
