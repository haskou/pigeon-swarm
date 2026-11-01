// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn encode(secret: &ExportedSessionRecord) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
