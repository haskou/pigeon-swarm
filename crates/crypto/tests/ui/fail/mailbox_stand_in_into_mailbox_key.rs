// SPDX-License-Identifier: AGPL-3.0-only
// PS-741: an OS-only stand-in key is never a mailbox key or a write key. There
// is no `From` or `Into` from either stand-in type into `MailboxKey` or
// `MailboxWriteKey`, and the fields are out of reach, so no path turns one
// into the other.
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn into_mailbox_key(key: StandInMailboxKey) -> MailboxKey {
    key.into()
}

fn from_into_mailbox_key(key: StandInMailboxKey) -> MailboxKey {
    MailboxKey::from(key)
}

fn into_write_key(key: StandInMailboxWriteKey) -> MailboxWriteKey {
    key.into()
}

fn from_into_write_key(key: StandInMailboxWriteKey) -> MailboxWriteKey {
    MailboxWriteKey::from(key)
}

fn mailbox_stand_in_into_write_key(key: StandInMailboxKey) -> MailboxWriteKey {
    MailboxWriteKey::from(key)
}

fn fields(key: &StandInMailboxKey, write_key: &StandInMailboxWriteKey) {
    let _ = &key.0;
    let _ = &write_key.0;
}

fn main() {
    let _ = (
        into_mailbox_key,
        from_into_mailbox_key,
        into_write_key,
        from_into_write_key,
        mailbox_stand_in_into_write_key,
        fields,
    );
}
