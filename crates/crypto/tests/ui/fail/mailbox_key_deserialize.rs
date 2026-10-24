// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn decode(text: &str) -> MailboxKey {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
