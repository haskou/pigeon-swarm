// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `key_protection_*_takes_the_charter` cases (ADR 0004
// section 13.3, ADR 0008 section 2.3 rule 5(a)): each call below is the
// accepted shape next to a refused one, with the same imports and the key
// protection charter as the last argument, so a case fails for the missing
// charter and not for an unresolved name. The calls are only compiled.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::hardware_key::{
    create_with_new_hardware_key, rewrap_onto_new_hardware_key,
};
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    ExistingRootKeyT1Wrap, create_with_os_keychain, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::factor_modes::{
    FactorAccess, change_password_with_factor, create_with_factor, unlock_with_factor,
};
use pigeon_crypto::local_protection::{
    UnlockEnvironment, Unlocked, WrappedRootKey, change_password, create_password_only,
    create_password_only_with_seed, unlock_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{
    FactorSource, KeyLocator, OsKeychainSource, RecordedAttempt, os_keychain_source,
};

fn password_only_calls_take_the_charter(
    wrapped: &WrappedRootKey,
    password: &Password,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    charter: &KeyProtectionCharter,
) {
    let _ = create_password_only(password, environment, charter);
    let _ = create_password_only_with_seed(password, seed, clock, environment, charter);
    let _ = unlock_password_only(
        wrapped,
        password,
        RamPolicy::Checked,
        &|| {},
        environment,
        charter,
    );
    let _ = change_password(wrapped, password, password, environment, charter);
}

fn factor_calls_take_the_charter(
    wrapped: &WrappedRootKey,
    password: &Password,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    source: &dyn FactorSource,
    locator: &KeyLocator,
    charter: &KeyProtectionCharter,
) {
    let access = || FactorAccess::new(source, locator);
    let _ = create_with_factor(Some(password), access(), seed, clock, environment, charter);
    let _ = unlock_with_factor(
        wrapped,
        Some(password),
        access(),
        RamPolicy::Checked,
        &|| {},
        environment,
        charter,
    );
    let _ =
        change_password_with_factor(wrapped, password, password, access(), environment, charter);
}

fn os_keychain_calls_take_the_charter(
    wrapped: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    first: RecordedAttempt<'_>,
    second: RecordedAttempt<'_>,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    charter: &KeyProtectionCharter,
) {
    let _ = create_with_os_keychain(password, source, first, seed, clock, environment, charter);
    let _ = rewrap_onto_os_keychain(
        wrapped,
        database_key,
        password,
        source,
        second,
        clock,
        environment,
        charter,
    );
}

fn hardware_key_calls_take_the_charter(
    wrapped: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    charter: &KeyProtectionCharter,
) {
    let _ = create_with_new_hardware_key(password, source, seed, clock, environment, charter);
    let _ = rewrap_onto_new_hardware_key(
        wrapped,
        database_key,
        password,
        source,
        environment,
        charter,
    );
}

fn the_owned_exits_take_the_charter(
    rewrap: ExistingRootKeyT1Wrap<'_>,
    unlocked: Unlocked,
    charter: &KeyProtectionCharter,
) -> OsKeychainSource {
    let _ = rewrap.into_attempt(charter);
    let _ = unlocked.into_parts(charter);
    os_keychain_source(charter)
}

fn main() {
    let _ = (
        password_only_calls_take_the_charter,
        factor_calls_take_the_charter,
        os_keychain_calls_take_the_charter,
        hardware_key_calls_take_the_charter,
        the_owned_exits_take_the_charter,
    );
    let charter = KeyProtectionCharter::mint();
    let _ = &charter;
}
