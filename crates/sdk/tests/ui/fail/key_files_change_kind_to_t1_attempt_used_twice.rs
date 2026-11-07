// SPDX-License-Identifier: AGPL-3.0-only
//! One re-wrap token reaches one move onto T1: a token given to
//! `change_kind_to_t1` is moved, so its recorded attempt reaches one write of
//! the T1 files (cards PS-843 and PS-973, holder SL-HOLD-PS973 H7).
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_store::key_files::KeyFiles;

fn probe(files: &KeyFiles<'_>, token: ExistingRootKeyT1Wrap<'_>) {
    let _ = files.change_kind_to_t1(token);
    let _ = files.change_kind_to_t1(token);
}

fn main() {}
