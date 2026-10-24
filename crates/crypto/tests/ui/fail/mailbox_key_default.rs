// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn build() -> MailboxKey {
        MailboxKey::default()
    }
    let _ = build;
}
