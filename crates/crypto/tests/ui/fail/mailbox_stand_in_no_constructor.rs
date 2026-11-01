// SPDX-License-Identifier: AGPL-3.0-only
// PS-741: outside the crate nobody draws or uses a stand-in mailbox key. The
// node gets only the public results (`MailboxPublicKey::stand_in`,
// `MailboxWritePublicKey::stand_in`, `MailboxRegistration::stand_in`), whose
// private halves are dropped inside the crate.
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};

fn use_one(key: &StandInMailboxKey, write_key: &StandInMailboxWriteKey) {
    let _ = key.sign(b"anything");
    let _ = key.public_key();
    let _ = write_key.public_key();
}

fn main() {
    let _ = StandInMailboxKey::generate();
    let _ = StandInMailboxWriteKey::generate();
    let _ = use_one;
}
