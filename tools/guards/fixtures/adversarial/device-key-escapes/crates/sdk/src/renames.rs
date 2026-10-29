// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: every rename of the type is reported (4 to 7); `as _` binds
//! nothing (8); a glob import keeps the name, so the call is seen (10).
use pigeon_crypto::device_auth::DeviceAuthKey as Key;
use pigeon_crypto::device_auth::{DeviceAuthKey as Other, DeviceAuthPublicKey};
pub use pigeon_crypto::device_auth::r#DeviceAuthKey as Raw;
use pigeon_crypto::device_auth::{self as auth, DeviceAuthKey as Nested};
use pigeon_crypto::device_auth::DeviceAuthKey as _;
use pigeon_crypto::device_auth::*;
fn glob() { let key = DeviceAuthKey::generate(); }
