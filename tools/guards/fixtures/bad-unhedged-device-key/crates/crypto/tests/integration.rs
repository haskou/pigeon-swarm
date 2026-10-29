// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: test code may call the unhedged constructor.
fn t() { let key = pigeon_crypto::device_auth::DeviceAuthKey::generate(); }
