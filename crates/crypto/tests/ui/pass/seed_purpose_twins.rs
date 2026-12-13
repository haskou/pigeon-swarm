// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `seed_*` boundary cases: each function below is the
// accepted shape next to one refused shape, with the same imports, so a case
// fails for the shape its name states and not for an unresolved name.
use pigeon_crypto_base::secret::Secret;
use pigeon_crypto_primitives::seed::{
    self, DeriveError, HistoryRoot, IdentityKeySeed, IdentityPqSeed,
};

fn one_function_per_purpose(
    seed_bytes: &[u8; 64],
) -> Result<(IdentityKeySeed, IdentityPqSeed, HistoryRoot), DeriveError> {
    Ok((
        seed::identity_key(seed_bytes)?,
        seed::identity_pq(seed_bytes)?,
        seed::history_root_v1(seed_bytes)?,
    ))
}

fn each_output_has_its_own_type(seed_bytes: &[u8; 64]) {
    fn wants_identity(_: IdentityKeySeed) {}
    if let Ok(key) = seed::identity_key(seed_bytes) {
        wants_identity(key);
    }
}

fn the_block_leaves_by_value_once(key: IdentityKeySeed) -> Secret<[u8; 32]> {
    key.into_secret()
}

fn an_output_moves(root: HistoryRoot) -> HistoryRoot {
    root
}

fn the_error_prints(seed_bytes: &[u8; 64]) -> String {
    format!("{:?}", seed::identity_key(seed_bytes).err())
}

fn main() {
    let _ = (
        one_function_per_purpose,
        each_output_has_its_own_type,
        the_block_leaves_by_value_once,
        an_output_moves,
        the_error_prints,
    );
}
