// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal entry (spike S1): a Kyber prekey made with the system clock.

use libsignal_protocol::{KyberPreKeyId, KyberPreKeyRecord, PrivateKey, kem};

pub fn kyber_prekey() {
    let signing_key = PrivateKey::deserialize(&[1_u8; 32]).unwrap();
    let _record = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(1),
        &signing_key,
    );
}
