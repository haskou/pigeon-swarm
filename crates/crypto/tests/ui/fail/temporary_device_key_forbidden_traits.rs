// SPDX-License-Identifier: AGPL-3.0-only
// PS-750: the temporary device key is a secret type like `DeviceAuthKey`: no
// `Debug`, `Display`, `Clone`, `PartialEq`, `Default` or `Serialize`.
use pigeon_crypto::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;

fn needs_debug<T: std::fmt::Debug>() {}
fn needs_display<T: std::fmt::Display>() {}
fn needs_clone<T: Clone>() {}
fn needs_eq<T: PartialEq>() {}
fn needs_default<T: Default>() {}
fn needs_serialize<T: serde::Serialize>() {}

fn main() {
    needs_debug::<TemporaryDeviceAuthKey>();
    needs_display::<TemporaryDeviceAuthKey>();
    needs_clone::<TemporaryDeviceAuthKey>();
    needs_eq::<TemporaryDeviceAuthKey>();
    needs_default::<TemporaryDeviceAuthKey>();
    needs_serialize::<TemporaryDeviceAuthKey>();
}
