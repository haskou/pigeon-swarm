// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an approved site (6 is clean); 7 opens a key block outside the
//! key wrap.
use crate::device_auth::DeviceAuthKey;

pub fn temporary_key() -> DeviceAuthKey { DeviceAuthKey::generate().unwrap() }
pub fn block() -> DeviceAuthKey { DeviceAuthKey::zeroed() }
