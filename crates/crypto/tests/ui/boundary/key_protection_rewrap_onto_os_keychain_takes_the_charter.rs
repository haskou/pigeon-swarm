// SPDX-License-Identifier: AGPL-3.0-only
// `local_protection::factor_modes::os_keychain::rewrap_onto_os_keychain` takes
// the key protection charter as its last argument (ADR 0004 section 13.3); a
// call without it does not compile (E0061), so a crate that cannot name
// `pigeon-key-protection-charter` cannot call it (twin:
// `key_protection_charter_twins`).
use pigeon_crypto::clock::Clock;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::factor_modes::os_keychain::rewrap_onto_os_keychain;
use pigeon_crypto::local_protection::{UnlockEnvironment, WrappedRootKey};
use pigeon_crypto::password::Password;
use pigeon_platform::keystore::{FactorSource, RecordedAttempt};

fn without_charter(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    attempt: RecordedAttempt<'_>,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) {
    let _ = rewrap_onto_os_keychain(
        current,
        database_key,
        password,
        source,
        attempt,
        clock,
        environment,
    );
}

fn main() {
    let _ = without_charter;
}
