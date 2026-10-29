// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an approved site, clean.
use pigeon_crypto::device_auth::DeviceAuthKey;

pub fn new() { let stand_in = DeviceAuthKey::generate(); }
