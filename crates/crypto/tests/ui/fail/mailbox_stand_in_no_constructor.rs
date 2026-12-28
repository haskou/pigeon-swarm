// SPDX-License-Identifier: AGPL-3.0-only
// Outside the crate nobody draws or uses a stand-in mailbox key. The
// node gets only the public results (`MailboxPublicKey::stand_in`,
// `MailboxWritePublicKey::stand_in`, `MailboxRegistration::stand_in`), whose
// private halves are dropped inside the crate.
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};
use pigeon_proto::mailbox_v1::MAILBOX_KEYS_DOMAIN;

fn use_one(key: &StandInMailboxKey, write_key: &StandInMailboxWriteKey) {
    let _ = key.sign(MAILBOX_KEYS_DOMAIN, b"anything");
    let _ = key.public_key();
    let _ = write_key.public_key();
}

fn main() {
    let _ = StandInMailboxKey::generate();
    let _ = StandInMailboxWriteKey::generate();
    let _ = use_one;
}
