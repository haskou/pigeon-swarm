// SPDX-License-Identifier: AGPL-3.0-only
// The expander of the wrap keys is private to the primitive layer, so no caller
// chooses a label (twin: `password_chain_purpose_twins::the_wrap_key_has_one_function_per_mode`).
fn main() {
    let _ = pigeon_crypto_primitives::unlock::expand(None, b"x", b"pigeon.unlock.v1");
}
