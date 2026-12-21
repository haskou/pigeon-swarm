// SPDX-License-Identifier: AGPL-3.0-only
//! The device state of `pigeon-store` lends its key to no other crate: the SDK reads the public
//! half and asks for the typed signatures, never for the key itself (E0624). The control:
//! `pass/device_state_signs_typed_statements.rs`.
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_store::device_state::DeviceState;

fn raw_key(state: &DeviceState) -> &DeviceAuthKey {
    state.auth_key()
}

fn main() {
    let _ = raw_key;
}
