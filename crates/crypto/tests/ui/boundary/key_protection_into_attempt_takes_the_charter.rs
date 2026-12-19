// SPDX-License-Identifier: AGPL-3.0-only
//
// `local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap::into_attempt`
// takes the key protection charter as its last argument (ADR 0004 section
// 13.3); a call without it does not compile (E0061), so a crate that cannot
// name `pigeon-key-protection-charter` cannot call it (twin:
// `key_protection_charter_twins`).
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;

fn without_charter(rewrap: ExistingRootKeyT1Wrap<'_>) {
    let _ = rewrap.into_attempt();
}

fn main() {
    let _ = without_charter;
}
