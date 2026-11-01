// SPDX-License-Identifier: AGPL-3.0-only
// PS-493, PS-510 (ADR 0021 section 2.2): the private bytes of a `MailboxWriteKey` leave
// the type only through the grant export of PS-494 and sealed under the root key
// (`MailboxWriteKey::wrap`). The crate-private scalar accessor, the constructor from a
// scalar (removed by PS-741) and the field are out of reach; there is no bytes getter.
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;

fn main() {
    fn reach_in(key: MailboxWriteKey) {
        let _ = key.scalar();
        let _ = MailboxWriteKey::from_scalar;
        let _ = &key.0;
    }
    let _ = reach_in;
}
