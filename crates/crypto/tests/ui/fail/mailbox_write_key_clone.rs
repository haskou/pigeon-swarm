// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<MailboxWriteKey>();
    // By method call on an owned value: no `clone` method (a call on a
    // `&MailboxWriteKey` would silently clone the reference, hence the owned receiver).
    fn duplicate(secret: MailboxWriteKey) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
