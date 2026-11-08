// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::mailbox_registration::{MailboxRegistration, VerifiedMailboxRegistration};

// The only way to a verified record is `verify_signature`: there is no `From`
// or `Into` from the record and no `Default` (PS-1094).
fn into_verified(record: MailboxRegistration) -> VerifiedMailboxRegistration {
    record.into()
}

fn from_record(record: MailboxRegistration) -> VerifiedMailboxRegistration {
    VerifiedMailboxRegistration::from(record)
}

fn by_default() -> VerifiedMailboxRegistration {
    VerifiedMailboxRegistration::default()
}

fn main() {
    let _ = (into_verified, from_record, by_default);
}
