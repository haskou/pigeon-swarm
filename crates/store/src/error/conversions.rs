// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the errors of the file system and of the `SQLCipher`
//! backend into [`StoreError`]. They keep the error kind, the class or the
//! extended result code only, never a path or a message (ADR 0028 section 2.1,
//! rule 7).

use pigeon_sqlcipher::BackendError;

use super::StoreError;

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Every class of the `SQLCipher` backend, one arm each and no wildcard: a new
/// class of the backend is a compile error here, never a fault.
impl From<BackendError> for StoreError {
    fn from(error: BackendError) -> Self {
        match error {
            BackendError::KeyRefused => Self::KeyRefused,
            BackendError::ContainerAuthentication => Self::ContainerAuthentication,
            BackendError::RecordAuthentication => Self::RecordAuthentication,
            BackendError::RecordSetAuthentication => Self::RecordSetAuthentication,
            BackendError::NoEncryption => Self::NoEncryption,
            BackendError::PolicyNotApplied(pragma) => Self::BackendPolicyNotApplied(pragma),
            BackendError::Fault(code) => Self::BackendFault(code),
            BackendError::Protection(error) => Self::Protection(error),
        }
    }
}
