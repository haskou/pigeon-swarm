// SPDX-License-Identifier: AGPL-3.0-only
// PS-493 (ADR 0021 section 2.2): `MailboxKey` has no exit at all. The crate-private
// way to sign with it and the field itself are out of reach of a caller; only the
// registered signing functions of the crate can use the key.
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn reach_in(key: MailboxKey) {
        let _ = key.sign(b"anything");
        let _ = &key.0;
    }
    let _ = reach_in;
}
