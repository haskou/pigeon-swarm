// SPDX-License-Identifier: AGPL-3.0-only
//! The calls the Keychain adapter makes, as a private trait: `calls.rs` implements it over the
//! leaf `pigeon-macos` on macOS, and the pure tests fake it on Linux. Every value it carries is
//! a platform type, so the decisions of the driver compile and run where the leaf does not.

use std::io::ErrorKind;

use zeroize::Zeroizing;

use super::classify::CallFailure;
use crate::keystore::t1_name::{MARK_LABEL, MARK_SERVICE, WITNESS_LABEL, WITNESS_SERVICE};

/// The `service` value of a T1 item.
const ITEM_SERVICE: &str = "pigeon-swarm";
/// The constant label of a T1 item: no profile data.
const ITEM_LABEL: &str = "Pigeon Swarm device key";

/// The three kinds of generic password the adapter keeps (spec section 3.15.5, Items), each
/// with its own service, so no search of one kind lists another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// The T1 item: account the name, a 32-byte value.
    Item,
    /// A store mark: account its tag, an empty value.
    Mark,
    /// The witness of a name: account the name, an empty value.
    Witness,
}

impl Kind {
    /// The `service` attribute of this kind.
    pub(super) const fn service(self) -> &'static str {
        match self {
            Self::Item => ITEM_SERVICE,
            Self::Mark => MARK_SERVICE,
            Self::Witness => WITNESS_SERVICE,
        }
    }

    /// The label of this kind.
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Item => ITEM_LABEL,
            Self::Mark => MARK_LABEL,
            Self::Witness => WITNESS_LABEL,
        }
    }
}

/// What the check of the pinned keychain file found (no keychain call).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeychainFile {
    /// A regular file.
    Regular,
    /// No file (`ENOENT`).
    Missing,
    /// Something else than a regular file.
    NotARegularFile,
    /// Any other error of the check.
    Unreadable,
    /// The password entry of the effective uid or its home could not be read.
    NoHome,
}

impl KeychainFile {
    /// The answer of the `lstat` of the pinned file: `None` when there is no path (the password
    /// entry or its home could not be read), else whether it is a regular file or the kind of
    /// its error. Only `ENOENT` is a missing file, the one `Absent` of the file check (ADR 0008
    /// section 2.3 rule 3: an `Absent` at first run sets up T2 for good); every other error
    /// stays temporary.
    pub(super) fn of_the_check(check: Option<Result<bool, ErrorKind>>) -> Self {
        match check {
            None => Self::NoHome,
            Some(Ok(true)) => Self::Regular,
            Some(Ok(false)) => Self::NotARegularFile,
            Some(Err(ErrorKind::NotFound)) => Self::Missing,
            Some(Err(_)) => Self::Unreadable,
        }
    }
}

/// The state bits of the keychain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeychainStatus {
    /// Unlocked.
    pub(super) unlocked: bool,
    /// Readable.
    pub(super) readable: bool,
    /// Writable.
    pub(super) writable: bool,
}

/// The stored value of a T1 item, as the leaf took it out of the framework's buffer (which it
/// wiped before the free). No `Debug`: it may hold the value.
pub(super) enum StoredValue {
    /// Exactly 32 bytes, wiped on drop.
    Value(Zeroizing<Vec<u8>>),
    /// The stored value has another length; nothing was copied.
    WrongLength,
}

/// The keychain calls of one operation, on the pinned login keychain of the effective user.
pub(super) trait KeychainCalls {
    /// The check of the pinned keychain file.
    fn keychain_file(&self) -> KeychainFile;
    /// Whether keychain user interaction is allowed for the process (after it was turned off
    /// once, before the first keychain call of the process).
    fn interaction_allowed(&self) -> Result<bool, CallFailure>;
    /// The check of the signature of this program: success when it is an Apple-issued one,
    /// else the status of the refusal. It reaches no keychain.
    fn own_signature(&self) -> Result<(), CallFailure>;
    /// The status of the keychain.
    fn status(&self) -> Result<KeychainStatus, CallFailure>;
    /// The accounts of at most `limit` generic passwords of `kind` (of `account` when given),
    /// attributes only; no match is the status `errSecItemNotFound`.
    fn accounts(
        &self,
        kind: Kind,
        account: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, CallFailure>;
    /// The stored value of the T1 item of `account`, taken against the 32 bytes of a T1 value.
    fn read_value(&self, account: &str) -> Result<StoredValue, CallFailure>;
    /// A new generic password of `kind` and `account` holding `value`, readable by any
    /// application of the user with no prompt.
    fn create(&self, kind: Kind, account: &str, value: &[u8]) -> Result<(), CallFailure>;
    /// The delete of the generic password of `kind` and `account`.
    fn delete(&self, kind: Kind, account: &str) -> Result<(), CallFailure>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_file_is_missing_and_every_other_error_stays_temporary() {
        let rows = [
            (None, KeychainFile::NoHome),
            (Some(Ok(true)), KeychainFile::Regular),
            (Some(Ok(false)), KeychainFile::NotARegularFile),
            (Some(Err(ErrorKind::NotFound)), KeychainFile::Missing),
            (
                Some(Err(ErrorKind::PermissionDenied)),
                KeychainFile::Unreadable,
            ),
            (
                Some(Err(ErrorKind::NotADirectory)),
                KeychainFile::Unreadable,
            ),
            (Some(Err(ErrorKind::Interrupted)), KeychainFile::Unreadable),
            (Some(Err(ErrorKind::Other)), KeychainFile::Unreadable),
        ];
        for (check, file) in rows {
            assert_eq!(KeychainFile::of_the_check(check), file, "{check:?}");
        }
    }

    #[test]
    fn each_kind_has_its_own_service_and_label() {
        let kinds = [Kind::Item, Kind::Mark, Kind::Witness];
        let services: Vec<&str> = kinds.iter().map(|kind| kind.service()).collect();
        assert_eq!(
            services,
            ["pigeon-swarm", "pigeon-swarm-store", "pigeon-swarm-witness"]
        );
        let labels: Vec<&str> = kinds.iter().map(|kind| kind.label()).collect();
        assert_eq!(
            labels,
            [
                "Pigeon Swarm device key",
                "Pigeon Swarm store mark",
                "Pigeon Swarm key witness"
            ]
        );
    }
}
