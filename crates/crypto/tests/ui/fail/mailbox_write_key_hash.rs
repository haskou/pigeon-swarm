// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<MailboxWriteKey>();
}
