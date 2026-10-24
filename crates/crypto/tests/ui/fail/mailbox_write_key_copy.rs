// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<MailboxWriteKey>();
}
