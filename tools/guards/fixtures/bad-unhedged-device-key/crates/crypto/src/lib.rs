// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture crypto crate: defines the key and holds two approved sites.
// A macro defined here declares a child module of the defining file (PS-724
// r2 finding 2); its call in `device_auth.rs` is what is reported.
macro_rules! declare { ($name:ident) => { mod $name; }; }
pub mod device_auth;
pub mod identity_records;
pub mod local_protection;
mod other;

#[cfg(test)]
mod tests {
    fn t() { let key = crate::device_auth::DeviceAuthKey::generate(); }
}
