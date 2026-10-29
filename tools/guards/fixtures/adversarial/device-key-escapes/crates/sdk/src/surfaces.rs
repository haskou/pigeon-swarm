// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: associated functions outside the table (5 to 7), the key
//! block functions outside the key wrap (8, twice), the unhedged constructor
//! as a value (9); the hedged constructor is clean (10).
fn unhedged() { let key = DeviceAuthKey::generate_unhedged(); }
fn from_bytes() { let key = DeviceAuthKey::from_bytes(&[0; 32]); }
fn default() { let key = DeviceAuthKey::default(); }
fn block() { let mut key = DeviceAuthKey::zeroed(); fill(DeviceAuthKey::fill_in_place(&mut key)); }
fn value() { let make = DeviceAuthKey::generate; }
fn hedged(root_key: &RootKey) { let key = DeviceAuthKey::generate_hedged(root_key); }
