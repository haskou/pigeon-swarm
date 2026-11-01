// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-ACCEPT864 A6): an own grant has no exit of its key any more, and the
// registration check is the receiver's, on what it parsed.
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::write_grant::WriteGrant;

fn main() {
    let _ = WriteGrant::write_key;
    let _ = WriteGrant::into_write_key;
    fn check(grant: &WriteGrant, registration: &MailboxRegistration) {
        let _ = grant.check_registration(registration);
    }
    let _ = check;
}
