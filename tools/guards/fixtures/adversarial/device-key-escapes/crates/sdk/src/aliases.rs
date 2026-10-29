// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: a `type` alias of the type, free or associated, is reported
//! (4 to 7), so the calls through the aliases (8) need no finding of their own.
type Key = DeviceAuthKey;
pub(crate) type Full = pigeon_crypto::device_auth::DeviceAuthKey;
impl Maker for Wrapper { type Output = DeviceAuthKey; }
impl Maker for DeviceAuthKey { type Output = Self; }
fn via_alias() { let key = Key::generate(); let other = <Wrapper as Maker>::Output::generate(); }
