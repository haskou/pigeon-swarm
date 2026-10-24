// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn encode(secret: &MailboxKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
