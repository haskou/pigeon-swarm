// SPDX-License-Identifier: AGPL-3.0-only
// A seed output is not printed (twin: `seed_purpose_twins::the_error_prints`).
fn print(seed_bytes: &[u8; 64]) -> Option<String> {
    let key = pigeon_crypto_primitives::seed::identity_key(seed_bytes).ok()?;
    Some(format!("{key:?}"))
}

fn main() {
    let _ = print;
}
