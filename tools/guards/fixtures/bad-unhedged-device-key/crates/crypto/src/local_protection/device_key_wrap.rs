// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: the key wrap may open into a zeroed block (7), but it is no
//! site of the unhedged constructor (8).
use crate::device_auth::DeviceAuthKey;

impl DeviceAuthKey {
    pub fn open() -> Self { let mut key = Self::zeroed(); key }
    pub fn rotate() -> Self { Self::generate().unwrap() }
}
