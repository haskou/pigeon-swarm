// SPDX-License-Identifier: AGPL-3.0-only
// A factor has no byte exit: it is only read by `unlock` (twin:
// `password_chain_purpose_twins::the_factor_is_compared_not_read`). The test
// reader `test_bytes` is not tried here: the `test-support` feature is on in
// the graph of this harness, so it resolves.
use pigeon_crypto_primitives::factor::Factor;

fn read(factor: &Factor) {
    let _ = factor.expose();
    let _ = factor.as_bytes();
    let _ = factor.read();
}

fn main() {
    let _ = read;
}
