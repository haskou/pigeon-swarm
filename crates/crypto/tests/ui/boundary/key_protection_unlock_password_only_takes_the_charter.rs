// SPDX-License-Identifier: AGPL-3.0-only
// `local_protection::unlock_password_only` takes the key protection charter as
// its last argument (ADR 0004 section 13.3); a call without it does not compile
// (E0061), so a crate that cannot name `pigeon-key-protection-charter` cannot
// call it (twin: `key_protection_charter_twins`).
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::local_protection::{UnlockEnvironment, WrappedRootKey, unlock_password_only};
use pigeon_crypto::password::Password;

fn without_charter(
    wrapped: &WrappedRootKey,
    password: &Password,
    ram: RamPolicy,
    raise_starts: &dyn Fn(),
    environment: &UnlockEnvironment<'_>,
) {
    let _ = unlock_password_only(wrapped, password, ram, raise_starts, environment);
}

fn main() {
    let _ = without_charter;
}
