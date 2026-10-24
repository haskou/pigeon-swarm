// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn encode(secret: &MailboxWriteKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
