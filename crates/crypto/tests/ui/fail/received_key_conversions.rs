// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863): no `From` or `Into` between the two key types, in either direction,
// by value or by reference. The probes of `received_write_key::tests` hold the same.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn from_received(key: ReceivedWriteKey) -> MailboxWriteKey {
        MailboxWriteKey::from(key)
    }
    fn into_own(key: ReceivedWriteKey) -> MailboxWriteKey {
        key.into()
    }
    fn from_own(key: MailboxWriteKey) -> ReceivedWriteKey {
        ReceivedWriteKey::from(key)
    }
    fn into_received(key: MailboxWriteKey) -> ReceivedWriteKey {
        key.into()
    }
    fn from_reference(key: &ReceivedWriteKey) -> MailboxWriteKey {
        MailboxWriteKey::from(key)
    }
    let _ = (from_received, into_own, from_own, into_received, from_reference);
}
