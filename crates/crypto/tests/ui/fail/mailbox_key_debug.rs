// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn print(secret: &MailboxKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
