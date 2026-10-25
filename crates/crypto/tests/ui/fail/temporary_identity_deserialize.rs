// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn main() {
    fn decode(text: &str) -> TemporaryIdentity {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
