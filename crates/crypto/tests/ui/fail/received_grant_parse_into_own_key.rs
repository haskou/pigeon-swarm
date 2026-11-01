// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863 option A): what a grant reader yields is never a `MailboxWriteKey`.
// `into_write_key` is gone and `write_key` gives the received type, on the result of both
// readers, so any 32 bytes in a parsed record never become a key the profile seals as its
// own.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::write_grant::WriteGrant;

fn main() {
    fn by_value(bytes: &[u8]) -> MailboxWriteKey {
        WriteGrant::parse(bytes).unwrap().into_write_key()
    }
    fn by_prefix(bytes: &[u8]) -> MailboxWriteKey {
        WriteGrant::parse_prefix(bytes).unwrap().0.into_write_key()
    }
    fn by_reference(bytes: &[u8]) {
        let grant = WriteGrant::parse(bytes).unwrap();
        let _: &MailboxWriteKey = grant.write_key();
    }
    let _ = (by_value, by_prefix, by_reference);
}
