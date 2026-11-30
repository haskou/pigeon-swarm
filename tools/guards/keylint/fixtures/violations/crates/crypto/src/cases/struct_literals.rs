// SPDX-License-Identifier: AGPL-3.0-only
//! Struct literals of key types by resolved path, with fields from inferred conversions: no `use` line of a
//! key type, no spelled type position, no row call (five shapes s1 to s5). Every line that holds a key value
//! is reported through the type the compiler recorded for it.

pub fn s1_curve_pair_literal_full_path(public: &[u8], private: &[u8]) -> Option<usize> {
    let pair = libsignal_protocol::KeyPair { public_key: public.try_into().ok()?, private_key: private.try_into().ok()? }; //~ KEY
    Some(pair.public_key.serialize().len()) //~ KEY
}

pub fn s2_kem_pair_literal_full_path(public: &[u8], secret: &[u8]) -> Option<usize> {
    let pair = libsignal_protocol::kem::KeyPair { public_key: public.try_into().ok()?, secret_key: secret.try_into().ok()? }; //~ KEY
    Some(core::mem::size_of_val(&pair)) //~ KEY
}

pub fn s3_pattern_destructure(public: &[u8], private: &[u8]) -> Option<usize> {
    let libsignal_protocol::KeyPair { public_key, private_key } = //~ KEY
        libsignal_protocol::KeyPair { public_key: public.try_into().ok()?, private_key: private.try_into().ok()? }; //~ KEY
    Some(public_key.serialize().len() + private_key.0.len()) //~ KEY
}

mod s4_glob_imported_builder {
    use libsignal_protocol::*;

    pub fn s4(id: &[u8], spk: &[u8], kyber: &[u8], sig: Vec<u8>, ksig: Vec<u8>) -> Option<PreKeyBundle> {
        let content = PreKeyBundleContent {
            registration_id: Some(1),
            device_id: Some(1u8.try_into().ok()?),
            pre_key_id: None,
            pre_key_public: None, //~ KEY
            signed_pre_key_id: Some(1u32.into()),
            signed_pre_key_public: Some(spk.try_into().ok()?), //~ KEY
            signed_pre_key_signature: Some(sig),
            identity_key: Some(id.try_into().ok()?), //~ KEY
            kyber_pre_key_id: Some(1u32.into()),
            kyber_pre_key_public: Some(kyber.try_into().ok()?), //~ KEY
            kyber_pre_key_signature: Some(ksig),
        };
        content.try_into().ok()
    }
}

mod s5_session_from_an_unvalidated_bundle {
    use libsignal_protocol::*;

    pub fn s5(id: &[u8], spk: &[u8], kyber: &[u8], sig: Vec<u8>, ksig: Vec<u8>) -> Option<()> {
        let content = PreKeyBundleContent {
            registration_id: Some(1),
            device_id: Some(1u8.try_into().ok()?),
            pre_key_id: None,
            pre_key_public: None, //~ KEY
            signed_pre_key_id: Some(1u32.into()),
            signed_pre_key_public: Some(spk.try_into().ok()?), //~ KEY
            signed_pre_key_signature: Some(sig),
            identity_key: Some(id.try_into().ok()?), //~ KEY
            kyber_pre_key_id: Some(1u32.into()),
            kyber_pre_key_public: Some(kyber.try_into().ok()?), //~ KEY
            kyber_pre_key_signature: Some(ksig),
        };
        process_prekey_bundle(&content.try_into().ok()?).ok()
    }
}
