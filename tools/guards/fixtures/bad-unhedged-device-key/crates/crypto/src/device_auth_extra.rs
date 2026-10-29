// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: included into the defining file, where the `include!` is what is
//! reported.
pub fn extra() -> DeviceAuthKey { DeviceAuthKey(Secret::drawn()) }
