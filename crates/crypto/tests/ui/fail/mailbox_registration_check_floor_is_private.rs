// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_registration::{MailboxRegistration, VersionFloor};

fn main() {
    // The floor check is private to the record: it is reachable only through
    // `verify` or through a `VerifiedMailboxRegistration`, so no caller reads a
    // floor for a record whose signature was never checked (PS-1094).
    fn check_unverified(record: &MailboxRegistration) {
        let _ = record.check_floor(&VersionFloor::Unset);
    }
    let _ = check_unverified;
}
