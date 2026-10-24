// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn same(a: &MailboxKey, b: &MailboxKey) -> bool {
        a == b
    }
    let _ = same;
}
