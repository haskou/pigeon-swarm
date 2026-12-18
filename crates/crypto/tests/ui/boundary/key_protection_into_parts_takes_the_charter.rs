// SPDX-License-Identifier: AGPL-3.0-only
// `local_protection::Unlocked::into_parts`, the one owned producer of a
// `RootKey`, takes the key protection charter as its last argument (ADR 0004
// section 13.3); a call without it does not compile (E0061), so a crate that
// cannot name `pigeon-key-protection-charter` cannot call it (twin:
// `key_protection_charter_twins`).
use pigeon_crypto::local_protection::Unlocked;

fn without_charter(unlocked: Unlocked) {
    let _ = unlocked.into_parts();
}

fn main() {
    let _ = without_charter;
}
