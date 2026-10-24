// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn decode(text: &str) -> MailboxWriteKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
