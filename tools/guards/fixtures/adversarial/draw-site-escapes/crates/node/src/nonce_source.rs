// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: the approved draw site of the node, which hands out
//! an alias of the generator (a known limit: the alias is not followed).

use rand::{TryRng as _, rngs::SysRng};

pub type Entropy = SysRng;

pub fn fill(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}
