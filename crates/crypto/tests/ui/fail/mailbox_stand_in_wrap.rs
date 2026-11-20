// SPDX-License-Identifier: AGPL-3.0-only
// PS-741: only a `MailboxKey` or a `MailboxWriteKey` can be sealed for the
// store. A stand-in key has no wrap of its own, and the wraps of the two key
// types do not accept it.
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_proto::mailbox_id::MailboxId;

fn seal_as_mailbox_key(key: &StandInMailboxKey, root_key: &RootKey) {
    let _ = MailboxKey::wrap(key, root_key);
}

fn seal_mailbox_stand_in_by_method(key: &StandInMailboxKey, root_key: &RootKey) {
    let _ = key.wrap(root_key);
}

fn seal_as_write_key(key: &StandInMailboxWriteKey, root_key: &RootKey, mailbox_id: &MailboxId) {
    let _ = MailboxWriteKey::wrap(key, root_key, mailbox_id);
}

fn seal_write_stand_in_by_method(
    key: &StandInMailboxWriteKey,
    root_key: &RootKey,
    mailbox_id: &MailboxId,
) {
    let _ = key.wrap(root_key, mailbox_id);
}

fn main() {
    let _ = (
        seal_as_mailbox_key,
        seal_mailbox_stand_in_by_method,
        seal_as_write_key,
        seal_write_stand_in_by_method,
    );
}
