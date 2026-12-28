// SPDX-License-Identifier: AGPL-3.0-only
// ADR 0021 section 2.2: `MailboxKey` has no exit in clear. The only
// way its scalar leaves the type is sealed under the root key (`MailboxKey::wrap`).
// The crate-private signing function and scalar accessor, the field itself, and the
// constructor from a scalar (removed) are out of reach of a caller.
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_proto::mailbox_v1::MAILBOX_READ_DOMAIN;

fn main() {
    fn reach_in(key: MailboxKey) {
        let _ = key.sign(MAILBOX_READ_DOMAIN, b"anything");
        let _ = key.scalar();
        let _ = MailboxKey::from_scalar;
        let _ = &key.0;
    }
    let _ = reach_in;
}
