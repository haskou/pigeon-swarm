// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `password_*`, `cost_*`, `unlock_*` and `factor_*`
// boundary cases: each function below is the accepted shape next to a refused
// one, with the same imports, so a case fails for the shape its name states
// and not for an unresolved name.
use pigeon_crypto_primitives::factor::{self, Factor, FactorFailure};
use pigeon_crypto_primitives::password::{self, Cost, CostError, PasswordKeyError, PwKey};
use pigeon_crypto_primitives::unlock::{self, UnlockError};
use pigeon_keys::aead::{self, WrapKey};
use pigeon_platform::keystore::{FactorSource, HardwareInput, KeyLocator};

fn the_password_key_has_one_path(
    salt: &[u8; password::SALT_LEN],
) -> Result<PwKey, PasswordKeyError> {
    password::pw_key(
        b"pw",
        salt,
        Cost::product(262_144).unwrap_or_else(|_: CostError| unreachable!()),
    )
}

fn a_cost_is_validated() -> Result<Cost, CostError> {
    Cost::product(262_144)
}

fn the_password_key_becomes_a_wrap_key(pw: &PwKey) -> Result<WrapKey, UnlockError> {
    unlock::password_only(pw)
}

fn the_wrap_key_has_one_function_per_mode(
    pw: &PwKey,
    factor: &Factor,
    salt: &[u8; password::SALT_LEN],
) -> Result<WrapKey, UnlockError> {
    let _ = unlock::factor_only(factor, salt)?;
    let wrap_key = unlock::password_and_factor(pw, factor)?;
    let mut body = [0_u8; 4];
    let _ = aead::seal_wrap(&wrap_key, &[0_u8; 12], b"", &mut body);
    Ok(wrap_key)
}

fn the_factor_comes_from_the_source(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    input: HardwareInput<'_>,
) -> Result<Factor, FactorFailure> {
    factor::derive(source, locator, input)
}

fn the_factor_is_compared_not_read(factor: &Factor, other: &Factor) -> bool {
    factor.same_as(other)
}

fn main() {
    let _ = (
        the_password_key_has_one_path,
        a_cost_is_validated,
        the_password_key_becomes_a_wrap_key,
        the_wrap_key_has_one_function_per_mode,
        the_factor_comes_from_the_source,
        the_factor_is_compared_not_read,
    );
}
