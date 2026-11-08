// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the PS-1094 fail tests
//! (`mailbox_registration_check_floor_is_private`,
//! `verified_mailbox_registration_struct_literal`,
//! `verified_mailbox_registration_from_record`): the type, `verify_signature`,
//! `check_floor` and `record` are reachable with the same imports and argument
//! types, so each fail test fails for the reason it names and not for a typo.
use pigeon_crypto::error::MailboxRegistrationError;
use pigeon_crypto::mailbox_registration::{
    MailboxRegistration, RegistrationOutcome, VerifiedMailboxRegistration, VersionFloor,
};

fn two_steps(
    record: &MailboxRegistration,
) -> Result<RegistrationOutcome, MailboxRegistrationError> {
    let verified: VerifiedMailboxRegistration = record.verify_signature()?;
    let _: &MailboxRegistration = verified.record();
    verified.check_floor(&VersionFloor::Unset)
}

fn main() {
    let _ = two_steps;
}
