// SPDX-License-Identifier: AGPL-3.0-only
//! `KeyFiles::change_kind_to_t1` takes the key protection charter as its last argument (ADR 0004
//! section 13.3): a call without it does not compile (E0061), so only a crate that can name
//! `pigeon-key-protection-charter` changes the key files this way (control:
//! `pass/key_protection_charter_twins.rs`).
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_store::key_files::KeyFiles;

fn without_charter(files: &KeyFiles<'_>, rewrap: ExistingRootKeyT1Wrap<'_>) {
    let _ = files.change_kind_to_t1(rewrap);
}

fn main() {
    let _ = without_charter;
}
