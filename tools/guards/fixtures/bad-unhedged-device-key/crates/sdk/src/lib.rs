// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: the benign control (7 to 17 stay clean), then a rename (18) and
//! a macro fragment before `generate` (19), which are reported.
pub mod intro;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};

fn generate() {}
pub fn hedged(root_key: &RootKey) { let key = DeviceAuthKey::generate_hedged(root_key); }
pub fn opened() { let key = DeviceAuthKey::open(&root_key, &wrapped, id); }
pub fn others() { let a = RootKey::generate(None); let b = WrappedDeviceAuthKey::generate(); generate(); }
pub fn typed(key: &DeviceAuthKey) -> Vec<DeviceAuthKey> { todo!() }
impl Holder { fn fresh() -> Self { Self::generate() } }
impl Holder { fn with<R>(show: impl FnOnce(&DeviceAuthKey) -> R) -> R { Self::generate_with(show) } }
const TEXT: &str = "DeviceAuthKey::generate()";
// DeviceAuthKey::generate() in a comment.
#[cfg(test)]
mod tests { fn t() { super::DeviceAuthKey::generate(); } }
use pigeon_crypto::device_auth::DeviceAuthKey as Key;
macro_rules! make { ($t:ty) => { <$t>::generate() }; }
