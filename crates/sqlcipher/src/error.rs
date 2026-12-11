// SPDX-License-Identifier: AGPL-3.0-only
//! The failures of the backend (ADR 0028 section 2.1 rule 7): each variant
//! carries a fixed class, a numeric result code or the fixed name of a pragma,
//! never a key, a path, a value or a message of the driver. `pigeon-store`
//! turns each into its own error with one `From` that lists every variant.

use pigeon_crypto::error::LocalProtectionError;
use thiserror::Error;

/// Everything the backend can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BackendError {
    /// The database did not open with this key (a wrong key, or a file that is
    /// not a database of this profile).
    #[error("the database does not open with this key")]
    KeyRefused,
    /// A page failed its `SQLCipher` HMAC; this connection is not used again.
    #[error("a page of the database failed its authentication")]
    ContainerAuthentication,
    /// A stored row the backend cannot represent as a row: a sequence number
    /// that is not a `u64` or a tag of another width.
    #[error("a stored row is not representable")]
    RecordAuthentication,
    /// A head, a table set or a scan the backend cannot represent, or pages
    /// that fail `PRAGMA quick_check`.
    #[error("the stored head or scan is not representable")]
    RecordSetAuthentication,
    /// The linked library has no encryption (an empty `cipher_version`):
    /// refusing to write unencrypted data.
    #[error("the database library has no encryption")]
    NoEncryption,
    /// A setting of the fixed policy did not read back as set; carries the
    /// fixed name of the setting only.
    #[error("the database policy `{0}` could not be applied")]
    PolicyNotApplied(&'static str),
    /// Any other failure of the driver; carries its extended result code when
    /// it gave one, and nothing else.
    #[error("backend fault{}", Code(*.0))]
    Fault(Option<i32>),
    /// The key statement could not be made in the crypto facade.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
}

/// The code of a [`BackendError::Fault`] as the end of its text: ` <code>`
/// when there is one, nothing otherwise.
struct Code(Option<i32>);

impl std::fmt::Display for Code {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(code) => write!(formatter, " {code}"),
            None => Ok(()),
        }
    }
}

/// A failure inside the crate: a [`BackendError`], which a driver error turns
/// into by [`fault`]. Private, so the public error converts from no driver
/// type and `?` works on both inside.
pub(crate) struct Failure(pub(crate) BackendError);

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        Self(fault(&error))
    }
}

impl From<Failure> for BackendError {
    fn from(Failure(error): Failure) -> Self {
        error
    }
}

impl From<BackendError> for Failure {
    fn from(error: BackendError) -> Self {
        Self(error)
    }
}

impl From<LocalProtectionError> for Failure {
    fn from(error: LocalProtectionError) -> Self {
        Self(BackendError::Protection(error))
    }
}

/// A driver error as a fault: the extended result code when there is one,
/// never its message (which can name a path or quote SQL text).
pub(crate) const fn fault(error: &rusqlite::Error) -> BackendError {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => {
            BackendError::Fault(Some(failure.extended_code))
        }
        _ => BackendError::Fault(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_failure_keeps_its_result_code_and_drops_its_message() {
        let message = "unable to open /home/someone/profile.db".to_owned();
        let failure = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some(message),
        );

        let error = fault(&failure);

        assert_eq!(
            error,
            BackendError::Fault(Some(rusqlite::ffi::SQLITE_CANTOPEN))
        );
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains('/'), "{shown}");
        assert!(!shown.contains("profile.db"), "{shown}");
        assert_eq!(
            error.to_string(),
            format!("backend fault {}", rusqlite::ffi::SQLITE_CANTOPEN)
        );
    }

    #[test]
    fn a_driver_failure_without_a_result_code_is_a_fault_with_no_code_and_no_value() {
        let failure = rusqlite::Error::InvalidParameterName("/home/someone/secret".to_owned());

        let error = fault(&failure);

        assert_eq!(error, BackendError::Fault(None));
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains('/'), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
        assert_eq!(error.to_string(), "backend fault");
    }

    #[test]
    fn each_conversion_keeps_its_class() {
        assert_eq!(
            Failure::from(BackendError::NoEncryption).0,
            BackendError::NoEncryption
        );
        let protection = LocalProtectionError::Malformed;
        assert_eq!(
            Failure::from(protection).0,
            BackendError::Protection(protection)
        );
        assert_eq!(
            Failure::from(rusqlite::Error::InvalidQuery).0,
            BackendError::Fault(None)
        );
    }
}
