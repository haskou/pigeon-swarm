// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::responder::BoundProvisioning;

fn main() {
    fn encode(secret: &BoundProvisioning) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
