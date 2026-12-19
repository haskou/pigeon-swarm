// SPDX-License-Identifier: AGPL-3.0-only
// `local_protection::change_password` takes the key protection charter as its
// last argument (ADR 0004 section 13.3); a call without it does not compile
// (E0061), so a crate that cannot name `pigeon-key-protection-charter` cannot
// call it (twin: `key_protection_charter_twins`).
use pigeon_crypto::local_protection::{UnlockEnvironment, WrappedRootKey, change_password};
use pigeon_crypto::password::Password;

fn without_charter(
    current: &WrappedRootKey,
    old_password: &Password,
    new_password: &Password,
    environment: &UnlockEnvironment<'_>,
) {
    let _ = change_password(current, old_password, new_password, environment);
}

fn main() {
    let _ = without_charter;
}
