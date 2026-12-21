// SPDX-License-Identifier: AGPL-3.0-only
//! The changes a password grant signs have no recovery variant: neither the listing of a
//! recovering device nor the revocation of the own key of a recovery. The control:
//! `pass/each_act_signs_its_own_changes.rs`.
use pigeon_core::own_list::PasswordListChange;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

fn probe(key: DeviceAuthPublicKey) -> PasswordListChange {
    PasswordListChange::ListRecovering(key)
}

fn main() {
    let _ = probe;
}
