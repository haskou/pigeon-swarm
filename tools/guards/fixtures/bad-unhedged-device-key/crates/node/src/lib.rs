// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture node crate: the intro service is a site (clean); the root is not (5).
pub mod intro;

pub fn key() { let key = pigeon_crypto::device_auth::DeviceAuthKey::generate(); }
