// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::record::SessionRecordAddress;

fn main() {
    fn encode(address: &SessionRecordAddress) -> String {
        serde_json::to_string(address).unwrap()
    }
    let _ = encode;
}
