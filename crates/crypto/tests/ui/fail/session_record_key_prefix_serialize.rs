// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::SessionRecordKeyPrefix;

fn main() {
    fn encode(prefix: &SessionRecordKeyPrefix) -> String {
        serde_json::to_string(prefix).unwrap()
    }
    let _ = encode;
}
