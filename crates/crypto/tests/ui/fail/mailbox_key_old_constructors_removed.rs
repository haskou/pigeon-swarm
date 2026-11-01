// SPDX-License-Identifier: AGPL-3.0-only
// PS-741: `MailboxKey` and `MailboxWriteKey` have two constructors each,
// `generate` (hedged) and `open_sealed` (the stored key, decrypted inside
// `mailbox_scalar.rs`). The old opener `open` and the rebuilders from a scalar
// or from bytes are gone or out of reach, under every spelling.
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

type Alias = MailboxKey;

fn main() {
    let _ = MailboxKey::open;
    let _ = MailboxWriteKey::open;
    let _ = <Alias>::from_scalar;
    let _ = MailboxWriteKey::from_scalar;
    let _ = <MailboxWriteKey>::from_private_bytes;
    let _ = MailboxWriteKey::from_granted_bytes;
}
