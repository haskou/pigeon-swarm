// SPDX-License-Identifier: AGPL-3.0-only
//! A dependent cannot make a key-file tier: only the first-run selection of this
//! crate does, so no caller writes a password-only key file where the selection
//! gave the key store (ADR 0008 section 2.3, rule 3).

use pigeon_key_protection::staged::KeyFileTier;
use pigeon_store::key_files::KeyFile;

fn main() {
    let _ = |key_file: KeyFile| KeyFileTier::PasswordOnly { key_file };
}
