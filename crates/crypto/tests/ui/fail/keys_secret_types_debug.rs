// SPDX-License-Identifier: AGPL-3.0-only
// The secret types of the key adapter have no `Debug`: a private key, a KEM
// secret key, the two AES-256-GCM purpose keys and a session record.
use pigeon_keys::aead::{ObjectKey, WrapKey};
use pigeon_keys::curve::CurvePrivateKey;
use pigeon_keys::kem::KemSecretKey;
use pigeon_keys::session_record::SignalSessionRecord;

fn main() {
    fn curve(key: &CurvePrivateKey) -> String {
        format!("{key:?}")
    }
    fn kem(key: &KemSecretKey) -> String {
        format!("{key:?}")
    }
    fn object(key: &ObjectKey) -> String {
        format!("{key:?}")
    }
    fn wrap(key: &WrapKey) -> String {
        format!("{key:?}")
    }
    fn record(key: &SignalSessionRecord) -> String {
        format!("{key:?}")
    }
    let _ = (curve, kem, object, wrap, record);
}
