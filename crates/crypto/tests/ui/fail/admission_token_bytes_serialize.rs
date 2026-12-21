// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_proto::mailbox_v1::AdmissionTokenBytes;

fn main() {
    fn encode(secret: &AdmissionTokenBytes) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
