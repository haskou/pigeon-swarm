// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;

fn main() {
    // The field is private: a value can only come from the canonical parser or
    // from a key the crate generated (PS-785).
    let _ = MailboxWritePublicKey([0_u8; 33]);
}
