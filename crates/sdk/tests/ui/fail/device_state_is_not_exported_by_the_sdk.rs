// SPDX-License-Identifier: AGPL-3.0-only
//! The device state holds the device signing key, so the SDK does not export
//! it: a dependent cannot even name the type (E0432).
use pigeon_sdk::DeviceState;

fn main() {}
