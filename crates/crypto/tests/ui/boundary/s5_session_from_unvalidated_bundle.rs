// SPDX-License-Identifier: AGPL-3.0-only
// The bundle of s4 handed to the session entry point, so a session starts on
// key bytes that no canonical parser read.
#![allow(dead_code)]

mod s5m {
    use libsignal_protocol::*;
    #[allow(clippy::too_many_arguments)]
    pub async fn s5<R: rand09::Rng + rand09::CryptoRng>(
        remote: &ProtocolAddress,
        local: &ProtocolAddress,
        sessions: &mut dyn SessionStore,
        identities: &mut dyn IdentityKeyStore,
        id: &[u8],
        spk: &[u8],
        kyber: &[u8],
        sig: Vec<u8>,
        ksig: Vec<u8>,
        rng: &mut R,
    ) -> Option<()> {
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
        process_prekey_bundle(
            remote,
            local,
            sessions,
            identities,
            &content.try_into().ok()?,
            std::time::SystemTime::now(),
            rng,
        )
        .await
        .ok()
    }
}

fn main() {}
