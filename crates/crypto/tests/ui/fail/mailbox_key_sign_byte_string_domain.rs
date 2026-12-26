// SPDX-License-Identifier: AGPL-3.0-only
// The mailbox key signs under a typed domain, never a byte string (E0308).
// `sign_for_tests` has the parameters of the crate-private `sign` it calls.
use pigeon_crypto::mailbox_key::MailboxKey;

fn main() {
    fn sign(key: &MailboxKey) {
        let _ = key.sign_for_tests(b"pigeon.mailbox-read.v1", b"fields");
    }
    let _ = sign;
}
