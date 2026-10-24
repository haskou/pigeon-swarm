// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn print(secret: &MailboxWriteKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
