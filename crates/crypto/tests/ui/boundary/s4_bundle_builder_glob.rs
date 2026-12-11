// SPDX-License-Identifier: AGPL-3.0-only
// A prekey bundle from a glob import and a builder literal whose key fields
// come from inferred conversions, then `TryFrom` into the bundle.
mod s4m {
    use libsignal_protocol::*;
    pub fn s4(id: &[u8], spk: &[u8], kyber: &[u8], sig: Vec<u8>, ksig: Vec<u8>) -> Option<u32> {
        let content = PreKeyBundleContent {
            registration_id: Some(1),
            device_id: Some(1u8.try_into().ok()?),
            pre_key_id: None,
            pre_key_public: None,
            signed_pre_key_id: Some(1u32.into()),
            signed_pre_key_public: Some(spk.try_into().ok()?),
            signed_pre_key_signature: Some(sig),
            identity_key: Some(id.try_into().ok()?),
            kyber_pre_key_id: Some(1u32.into()),
            kyber_pre_key_public: Some(kyber.try_into().ok()?),
            kyber_pre_key_signature: Some(ksig),
        };
        let bundle: PreKeyBundle = content.try_into().ok()?;
        bundle.registration_id().ok()
    }
}

fn main() {
    let _ = s4m::s4(&[], &[], &[], Vec::new(), Vec::new());
}
