// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::ExportedSessionRecord;

fn main() {
    fn decode(text: &str) -> ExportedSessionRecord {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
