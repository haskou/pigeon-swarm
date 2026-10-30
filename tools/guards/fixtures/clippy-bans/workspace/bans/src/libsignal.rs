// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal entry (spike S1): a Kyber prekey made with the system clock. The
//! private key comes in as an argument of the alias type of `libsignal_keys`, so this
//! file never spells a banned key type (PS-785: each type row fires exactly once).

use crate::libsignal_keys::PlantedKey1;
use libsignal_protocol::{KyberPreKeyId, KyberPreKeyRecord, kem};

pub fn kyber_prekey(signing_key: &PlantedKey1) {
    let _record = KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(1),
        signing_key,
    );
}
