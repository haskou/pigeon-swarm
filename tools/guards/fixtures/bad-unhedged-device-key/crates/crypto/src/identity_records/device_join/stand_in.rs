// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an approved site, clean (a call, and the function as a value).
use crate::device_auth::DeviceAuthKey;

fn fresh() { let key = DeviceAuthKey::generate(); }
fn many() { let keys = std::iter::repeat_with(DeviceAuthKey::generate); }
