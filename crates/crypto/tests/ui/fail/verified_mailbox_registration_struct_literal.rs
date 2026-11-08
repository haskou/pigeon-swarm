// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_registration::{MailboxRegistration, VerifiedMailboxRegistration};

fn main() {
    // The field is private: a verified record can only come from
    // `MailboxRegistration::verify_signature` (PS-1094).
    fn forge(record: MailboxRegistration) -> VerifiedMailboxRegistration {
        VerifiedMailboxRegistration { record }
    }
    let _ = forge;
}
