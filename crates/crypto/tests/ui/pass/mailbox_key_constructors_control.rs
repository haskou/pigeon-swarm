// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the PS-741 fail tests (`mailbox_key_generate_without_root_key`,
//! `mailbox_key_old_constructors_removed`, `mailbox_stand_in_*`): the two
//! constructors of each mailbox key type, their wraps, the three named
//! stand-ins and the stand-in types are reachable with the same imports and
//! argument types, so each fail test fails for the reason it names and not for
//! a typo.
use pigeon_crypto::clock::Clock;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::mailbox_key_wrap::{WrappedMailboxKey, WrappedMailboxWriteKey};
use pigeon_crypto::mailbox_key::{MailboxKey, MailboxPublicKey};
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};
use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use pigeon_proto::mailbox_id::MailboxId;

fn constructors(
    root_key: &RootKey,
    clock: &dyn Clock,
    wrapped: &WrappedMailboxKey,
    wrapped_write_key: &WrappedMailboxWriteKey,
    mailbox_id: &MailboxId,
) {
    if let Ok(key) = MailboxKey::generate(root_key, clock) {
        let _ = MailboxKey::wrap(&key, root_key);
        let _ = key.wrap(root_key);
    }
    let _ = <MailboxKey>::generate(root_key, clock);
    if let Ok(write_key) = MailboxWriteKey::generate(root_key, clock) {
        let _ = MailboxWriteKey::wrap(&write_key, root_key, mailbox_id);
        let _ = write_key.wrap(root_key, mailbox_id);
    }
    if let Ok(public) = MailboxPublicKey::stand_in() {
        let _ = MailboxKey::open_sealed(root_key, wrapped, &public);
    }
    if let Ok(write_public) = MailboxWritePublicKey::stand_in() {
        let _ = MailboxWriteKey::open_sealed(root_key, wrapped_write_key, mailbox_id, &write_public);
    }
    if let Ok(record) = MailboxRegistration::stand_in() {
        let _ = record.mailbox_id();
    }
}

fn holds(_: &StandInMailboxKey, _: &StandInMailboxWriteKey) {}

fn main() {
    let _ = (constructors, holds);
}
