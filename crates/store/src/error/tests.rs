// SPDX-License-Identifier: AGPL-3.0-only
//! Each family of [`StoreError`] converts into it with `From`, and the wrapper
//! shows the text of the family variant unchanged.

use super::*;

#[test]
fn a_family_variant_converts_into_the_store_error_that_wraps_it() {
    assert_eq!(
        StoreError::from(KeyFileError::NoProfile),
        StoreError::KeyFile(KeyFileError::NoProfile)
    );
    assert_eq!(
        StoreError::from(IdentityError::AccountMismatch),
        StoreError::Identity(IdentityError::AccountMismatch)
    );
    assert_eq!(
        StoreError::from(PrekeyError::HeldPrekeysOverCap),
        StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
    );
    assert_eq!(
        StoreError::from(ContactError::TrustChanged),
        StoreError::Contact(ContactError::TrustChanged)
    );
    assert_eq!(
        StoreError::from(SessionError::ReservedRecordName),
        StoreError::Session(SessionError::ReservedRecordName)
    );
    assert_eq!(
        StoreError::from(OwnRecordError::OfferedKeysFull),
        StoreError::OwnRecord(OwnRecordError::OfferedKeysFull)
    );
    assert_eq!(
        StoreError::from(OwnDeviceError::RotationMarkFull),
        StoreError::OwnDevice(OwnDeviceError::RotationMarkFull)
    );
    assert_eq!(
        StoreError::from(MailboxError::MailboxKeyDoesNotOpen),
        StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
    );
    assert_eq!(
        StoreError::from(BatchSequenceError::NodePeerIdInvalid),
        StoreError::BatchSequence(BatchSequenceError::NodePeerIdInvalid)
    );
}

#[test]
fn the_wrapper_shows_the_text_of_the_family_variant_and_nothing_else() {
    assert_eq!(
        StoreError::Contact(ContactError::ContactPinChanged).to_string(),
        "the contact is pinned to another identity key"
    );
    assert_eq!(
        StoreError::KeyFile(KeyFileError::KeyFileVersionUnknown).to_string(),
        "the key file has a format version this build does not know"
    );
    assert_eq!(
        StoreError::Mailbox(MailboxError::SenderAddressInvalid).to_string(),
        "the sender device address is not canonical"
    );
}
