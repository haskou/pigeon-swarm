// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: a child module declared by `declare!(hidden);` in the defining
//! file sees the private field; the macro call is what is reported.
pub fn unhedged() -> super::DeviceAuthKey { super::DeviceAuthKey(Secret::drawn()) }
