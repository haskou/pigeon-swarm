// SPDX-License-Identifier: AGPL-3.0-only
// PS-493 (ADR 0021 section 2.2): the private bytes of a `MailboxWriteKey` leave
// the type only through the grant export of PS-494. The field is out of reach
// of a caller and there is no bytes getter.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn reach_in(key: MailboxWriteKey) {
        let _ = &key.0;
    }
    let _ = reach_in;
}
