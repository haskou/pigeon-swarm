// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863): a function shaped like `own_mailboxes::create`, or anything else
// that takes `&MailboxWriteKey`, refuses a received key, without an import of the store.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn own_mailbox_create(_write_key: &MailboxWriteKey) {}

fn main() {
    fn give(key: &ReceivedWriteKey) {
        own_mailbox_create(key);
    }
    let _ = give;
}
