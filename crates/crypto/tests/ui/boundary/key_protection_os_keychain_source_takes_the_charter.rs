// SPDX-License-Identifier: AGPL-3.0-only
// `pigeon_platform::keystore::os_keychain_source`, the one product
// constructor of the sealed T1 factor source, takes only the key protection
// charter (ADR 0008 section 2.3 rule 5(a), ADR 0004 section 13.3); a call
// without it does not compile (E0061), so a crate that cannot name
// `pigeon-key-protection-charter` cannot make the source (twin:
// `key_protection_charter_twins`).
use pigeon_platform::keystore::os_keychain_source;

fn without_charter() {
    let _ = os_keychain_source();
}

fn main() {
    let _ = without_charter;
}
