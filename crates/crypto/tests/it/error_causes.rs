// SPDX-License-Identifier: AGPL-3.0-only
//! An error of this crate that keeps its cause as `source` names only its own
//! level in its text, so a chain printer shows the cause once (`code-style.md`,
//! the error rule).

use std::error::Error;

use pigeon_crypto::{
    error::{DirectoryError, IdentityKeyError, MailboxRegistrationError, RecordError},
    identity_records::device_list::observation::error::ObservationError,
    kdf::{HeaderError, KdfError},
};
use pigeon_proto::{directory::DirectoryEncodingError, identity_records::RecordEncodingError};

#[test]
fn an_error_that_wraps_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
    let encoding =
        "error::tests::an_encoding_refusal_names_itself_and_leaves_its_cause_to_the_source";
    let registration =
        "error::tests::a_registration_key_refusal_names_its_key_and_leaves_the_cause_to_the_source";
    let table: [(String, Box<dyn Error>, &str, String); 6] = [
        (
            format!("{encoding}: record"),
            Box::new(RecordError::from(RecordEncodingError::Malformed)),
            "identity record refused",
            RecordEncodingError::Malformed.to_string(),
        ),
        (
            format!("{encoding}: directory"),
            Box::new(DirectoryError::from(DirectoryEncodingError::Malformed)),
            "directory message refused",
            DirectoryEncodingError::Malformed.to_string(),
        ),
        (
            format!("{registration}: mailbox key"),
            Box::new(MailboxRegistrationError::MailboxKey(
                IdentityKeyError::BadLength,
            )),
            "the mailbox public key is not valid",
            IdentityKeyError::BadLength.to_string(),
        ),
        (
            format!("{registration}: write key"),
            Box::new(MailboxRegistrationError::WriteKey(
                IdentityKeyError::NotCanonical,
            )),
            "the write public key is not valid",
            IdentityKeyError::NotCanonical.to_string(),
        ),
        (
            "kdf::tests::a_header_refusal_names_itself_and_leaves_its_cause_to_the_source"
                .to_owned(),
            Box::new(KdfError::from(HeaderError::Length)),
            "invalid KDF header",
            "the KDF header has the wrong length".to_owned(),
        ),
        (
            "identity_records::device_list::observation::tests::a_refused_list_names_itself_and_leaves_its_cause_to_the_source"
                .to_owned(),
            Box::new(ObservationError::from(RecordError::InvalidKey)),
            "the device list was refused",
            RecordError::InvalidKey.to_string(),
        ),
    ];
    for (case, error, display, cause) in table {
        assert_eq!(error.to_string(), display, "{case}");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause),
            "{case}"
        );
    }
}
