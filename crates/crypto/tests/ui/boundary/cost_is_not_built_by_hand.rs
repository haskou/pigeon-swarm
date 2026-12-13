// SPDX-License-Identifier: AGPL-3.0-only
// A `Cost` has private fields: it is made only by `Cost::product` (twin:
// `password_chain_purpose_twins::a_cost_is_validated`).
use pigeon_crypto_primitives::password::Cost;

fn main() {
    let _ = Cost {
        memory_kib: 262_144,
        passes: 3,
    };
}
