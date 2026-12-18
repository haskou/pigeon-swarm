// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the `existing_root_key_t1_wrap_*` fail tests: with the
//! same imports, the token of a checked T1 re-wrap is nameable, its wraps are read by
//! reference and its attempt is given up by value, and the re-wrap that mints it has
//! the documented signature, so each fail test fails for the reason it names.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    ExistingRootKeyT1Wrap, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::{UnlockEnvironment, WrappedRootKey};
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{FactorSource, RecordedAttempt};

fn read<'lock>(
    token: ExistingRootKeyT1Wrap<'lock>,
    charter: &KeyProtectionCharter,
) -> (usize, RecordedAttempt<'lock>) {
    let wrap: &WrappedRootKey = token.wrap();
    let replaced: &WrappedRootKey = token.replaced();
    let database_key: &WrappedDatabaseKey = token.database_key();
    let length = wrap.to_bytes().len() + replaced.to_bytes().len() + database_key.to_bytes().len();
    (length, token.into_attempt(charter))
}

fn mint<'lock>(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    attempt: RecordedAttempt<'lock>,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    charter: &KeyProtectionCharter,
) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> {
    rewrap_onto_os_keychain(
        current,
        database_key,
        password,
        source,
        attempt,
        clock,
        environment,
        charter,
    )
}

fn main() {
    let _ = read;
    let _ = mint;
}
