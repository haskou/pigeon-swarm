// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn build() -> MailboxWriteKey {
        MailboxWriteKey::default()
    }
    let _ = build;
}
