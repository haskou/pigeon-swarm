// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn main() {
    fn decode(text: &str) -> IdentityPqKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
