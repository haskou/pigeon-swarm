// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: a child module of the defining file sees the private field; the
//! `mod raw;` item in the defining file is what is reported.
pub fn unhedged() -> super::DeviceAuthKey { super::DeviceAuthKey(Secret::drawn()) }
