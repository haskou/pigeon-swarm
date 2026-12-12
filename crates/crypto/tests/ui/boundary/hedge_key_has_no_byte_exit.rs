// SPDX-License-Identifier: AGPL-3.0-only
// A hedge key has no byte exit; the test reader `test_bytes` is not tried
// here, because the `test-support` feature is on in the graph of this harness
// (twin: `random_purpose_twins::a_hedged_value_has_one_path`).
use pigeon_crypto_primitives::random::hedge::HedgeKey;

fn read(hedge_key: &HedgeKey) {
    let _ = hedge_key.expose();
    let _ = hedge_key.as_bytes();
    let _ = hedge_key.read();
}

fn main() {
    let _ = read;
}
