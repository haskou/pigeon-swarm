// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: no site; 5 to 8 are reported, the test module is not.
use crate::device_auth::DeviceAuthKey;

pub fn a() { let key = DeviceAuthKey::generate(); }
pub fn b() { let key = crate::device_auth::DeviceAuthKey::generate(); }
pub fn c() { let make = DeviceAuthKey::generate; }
pub fn d() { let key = DeviceAuthKey::generate_unhedged(); }

#[cfg(test)]
mod tests {
    fn t() { let key = super::DeviceAuthKey::generate(); }
}
