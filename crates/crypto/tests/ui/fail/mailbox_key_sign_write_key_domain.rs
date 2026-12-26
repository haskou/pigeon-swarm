// SPDX-License-Identifier: AGPL-3.0-only
// The mailbox key signs under no domain of a mailbox write key (E0308).
// `sign_for_tests` has the parameters of the crate-private `sign` it calls.
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_proto::mailbox_v1::MAILBOX_PUT_DOMAIN;

fn main() {
    fn sign(key: &MailboxKey) {
        let _ = key.sign_for_tests(MAILBOX_PUT_DOMAIN, b"fields");
    }
    let _ = sign;
}
