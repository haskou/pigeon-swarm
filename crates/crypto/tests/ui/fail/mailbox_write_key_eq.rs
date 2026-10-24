// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn same(a: &MailboxWriteKey, b: &MailboxWriteKey) -> bool {
        a == b
    }
    let _ = same;
}
