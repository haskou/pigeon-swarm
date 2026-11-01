// SPDX-License-Identifier: AGPL-3.0-only
// PS-493, PS-510 (ADR 0021 section 2.2): `MailboxKey` has no exit in clear. The only
// way its scalar leaves the type is sealed under the root key (`MailboxKey::wrap`).
// The crate-private signing function and scalar accessor, the field itself, and the
// constructor from a scalar (removed by PS-741) are out of reach of a caller.
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn reach_in(key: MailboxKey) {
        let _ = key.sign(b"anything");
        let _ = key.scalar();
        let _ = MailboxKey::from_scalar;
        let _ = &key.0;
    }
    let _ = reach_in;
}
