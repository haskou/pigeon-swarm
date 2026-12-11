// SPDX-License-Identifier: AGPL-3.0-only
//! Each family of [`StoreError`] converts into it with `From`, the wrapper
//! shows the text of the family variant unchanged, and the database classes
//! name no backend and carry no key, path or value (ADR 0028 section 2.1,
//! rule 7).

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
        StoreError::from(SessionError::SessionRecordChanged),
        StoreError::Session(SessionError::SessionRecordChanged)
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
    assert_eq!(
        StoreError::from(HistoryError::HistoryDamaged),
        StoreError::History(HistoryError::HistoryDamaged)
    );
    assert_eq!(
        StoreError::from(OutboxError::CopyInvalid),
        StoreError::Outbox(OutboxError::CopyInvalid)
    );
    assert_eq!(
        StoreError::from(SeenMessageError::SeenMessageMalformed),
        StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed)
    );
    assert_eq!(
        StoreError::from(MessageRequestError::RequestChanged),
        StoreError::MessageRequest(MessageRequestError::RequestChanged)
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
    assert_eq!(
        StoreError::History(HistoryError::CursorOutOfRange).to_string(),
        "the history cursor is above the end of the conversation"
    );
    assert_eq!(
        StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed).to_string(),
        "a seen message record is malformed"
    );
    assert_eq!(
        StoreError::SeenMessage(SeenMessageError::SeenMessageNotOwed).to_string(),
        "the seen message is not owed an acknowledgement"
    );
    assert_eq!(
        StoreError::MessageRequest(MessageRequestError::RequestMalformed).to_string(),
        "a message request record is malformed"
    );
    assert_eq!(
        StoreError::MessageRequest(MessageRequestError::RequestChanged).to_string(),
        "the message request changed since its eviction was decided"
    );
    assert_eq!(
        StoreError::MessageRequest(MessageRequestError::RequestAccepted).to_string(),
        "the account of the message request is an accepted correspondent"
    );
    assert_eq!(
        StoreError::MessageRequest(MessageRequestError::RequestUnreadable).to_string(),
        "the message request to evict does not read back"
    );
}

#[test]
fn each_database_class_shows_a_fixed_text_that_names_no_backend() {
    let shown = [
        (
            StoreError::KeyRefused,
            "the database does not open with this key",
        ),
        (
            StoreError::ContainerAuthentication,
            "a page of the database failed its authentication",
        ),
        (
            StoreError::NoEncryption,
            "the database library has no encryption",
        ),
        (
            StoreError::BackendPolicyNotApplied("secure_delete"),
            "the database policy `secure_delete` could not be applied",
        ),
        (
            StoreError::StorageMissingOrPresent,
            "the database file is missing or already present",
        ),
        (
            StoreError::ReservedRecordName,
            "the record name is reserved for a table of the store",
        ),
        (StoreError::BackendFault(Some(26)), "backend fault 26"),
        (StoreError::BackendFault(None), "backend fault"),
    ];
    for (error, text) in shown {
        assert_eq!(error.to_string(), text);
        assert!(!text.to_ascii_lowercase().contains("sqlite"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("sqlcipher"), "{text}");
    }
}

#[test]
fn a_driver_failure_keeps_its_result_code_and_drops_its_message() {
    let message = "unable to open /home/someone/profile.db".to_owned();
    let failure = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
        Some(message),
    );

    let error = StoreError::from(failure);

    assert_eq!(
        error,
        StoreError::BackendFault(Some(rusqlite::ffi::SQLITE_CANTOPEN))
    );
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains('/'), "{shown}");
    assert!(!shown.contains("profile.db"), "{shown}");
}

#[test]
fn a_driver_failure_without_a_result_code_is_a_fault_with_no_code_and_no_value() {
    let failure = rusqlite::Error::InvalidParameterName("/home/someone/secret".to_owned());

    let error = StoreError::from(failure);

    assert_eq!(error, StoreError::BackendFault(None));
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains('/'), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
}
