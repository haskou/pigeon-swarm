// SPDX-License-Identifier: AGPL-3.0-only
//! The key files of a profile (`<db>.rootkey`, locators, the T1 attempt list)
//! and the profile lock.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The key files of a profile (`<db>.rootkey`, locators, the T1 attempt list)
/// and the profile lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyFileError {
    /// No `<db>.rootkey` file: there is no profile here.
    #[error("no profile was found")]
    NoProfile,
    /// The profile already exists; creating it again would overwrite it.
    #[error("a profile already exists here")]
    AlreadyExists,
    /// A key file is at the path, with no database file and no staging database
    /// `<db>.creating` beside it: the key file of a database that was moved away,
    /// never the leftover of a creation, since a creation writes its key file only
    /// beside its staging database (spec section 3.15.7, "Lifetime"). The clearing
    /// of an incomplete creation refuses it with nothing removed or written.
    #[error("a key file is here without its database")]
    KeyFileWithoutDatabase,
    /// The `<db>.rootkey` file is malformed (length, or a wrap inside).
    #[error("the key file is malformed")]
    KeyFileMalformed,
    /// The `<db>.rootkey` format version is below the reader's floor (ADR 0012
    /// AG3): this build no longer reads it. Final; nothing was derived.
    #[error("the key file has a format version this build no longer reads")]
    KeyFileVersionBelowFloor,
    /// The `<db>.rootkey` format version is newer than this build knows (ADR
    /// 0012 AG4): the profile was written by a newer release. Final; nothing
    /// was derived. Distinct from [`KeyFileError::KeyFileVersionBelowFloor`] so
    /// the caller can tell the user to update rather than to restore.
    #[error("the key file has a format version this build does not know")]
    KeyFileVersionUnknown,
    /// The locator of the wrap's factor kind is missing, too large,
    /// truncated, of an unknown version or names another kind. ADR 0008
    /// section 2.10 classes this as key loss: the factor cannot be produced.
    /// Nothing is deleted.
    #[error("the device key locator is unavailable")]
    LocatorUnusable,
    /// A locator and a wrap name different factor kinds: a new locator and a new wrap that disagree
    /// (or a wrap with a locator its kind has none of), a kind change that keeps the kind, a
    /// replacement wrap of another kind than the stored one, or a clean-up of the T1 attempt list
    /// given a factor source of another kind than `os-keychain` (card PS-967; nothing was asked of
    /// the source). The unlock token case is [`KeyFileError::UnlockTokenMismatch`].
    #[error("the locator and the wrap name different factor kinds")]
    KindMismatch,
    /// The unlock token given to `remove_other_locators` does not name the stored wrapped root key:
    /// it comes from another profile, from a wrap of another kind, or from a wrap replaced since
    /// the unlock (PS-841, PS-849). Nothing was removed. Not a corrupt locator and wrap pair.
    #[error("the unlock token does not name the stored key file")]
    UnlockTokenMismatch,
    /// A locator of kind `os-keychain` (`0x10`) was given to `KeyFiles::create` or
    /// `KeyFiles::change_kind` without a recorded attempt (card PS-967, holder SL-HOLD-PS967 note
    /// 3/6): a T1 locator is written only by `KeyFiles::create_t1`, from the attempt whose name the
    /// attempt list holds. Nothing was written.
    #[error("a T1 locator is written only from a recorded attempt")]
    T1LocatorNeedsAnAttempt,
    /// The attempt list of the profile holds its cap of entries (spec section
    /// 3.3: 8): a new T1 set-up is a temporary failure until a clean-up retires
    /// an entry (card PS-967). Nothing was written.
    #[error("the T1 attempt list is full")]
    AttemptListFull,
    /// The attempt list of the profile is not its one canonical encoding, or is
    /// larger than its cap (ADR 0008 section 2.10, card PS-967). It is kept byte
    /// for byte; recording, clean-up and profile removal refuse to go on.
    #[error("the T1 attempt list is malformed")]
    AttemptListMalformed,
    /// The prepared name is already in the attempt list: an adapter returned a
    /// name twice (card PS-967). Nothing was written.
    #[error("the name is already in the T1 attempt list")]
    AttemptAlreadyListed,
    /// The attempt given to `KeyFiles::create_t1` is no longer in the attempt
    /// list, re-read under its lock (holder SL-HOLD-PS967 note 7/6 item 2): a
    /// clean-up may have removed its item. Nothing was written.
    #[error("the T1 attempt is no longer listed")]
    AttemptNotListed,
    /// The re-wrap given to `KeyFiles::change_kind_to_t1` was checked against another wrapped root
    /// key or wrapped database key than the key file holds: another profile's token, or a key file
    /// rewritten since (card PS-973, holder SL-HOLD-PS973 H8). Nothing was written.
    #[error("the T1 re-wrap was checked against another key file")]
    WrapOfAnotherKeyFile,
    /// The key store still has work for this profile: an entry of the T1 attempt list is not
    /// retired (card PS-967), or the store of its T1 item answered `Temporary` (card PS-963).
    /// The profile is not removed; nothing was written or removed. The user retries once the
    /// store is unlocked and answers, or after a reboot.
    #[error("the key store is not ready to remove this profile")]
    KeyStoreNotReady,
    /// The profile lock given to a key-file rewrite (`change_kind`, `remove_other_locators`,
    /// `replace_root_key`) was taken for another database than the one these key files belong to
    /// (PS-862, holder decision SL-PS842H). Refused before any read, write or remove: nothing was
    /// read or changed. Carries neither path.
    #[error("the profile lock is not the lock of this database")]
    LockOfAnotherDatabase,
    /// A database path the key files cannot be named after: no file name (`..`, `/`, empty), a
    /// dangling symlink, or a file name the database name rule of
    /// `pigeon_platform::profile_lock::canonical_database_path` refuses (card PS-865, review
    /// SL-PS865, criterion 7b): not printable ASCII, one of `< > : " / \ | ? * ~`, a trailing `.`
    /// or space, a DOS device stem, or the tail of a file beside a profile (`.rootkey`,
    /// `.locator-<kk>`, `.lock`, `-wal`, `-shm`, `-journal`, `.creating`, `.t1-attempts`, `.tmp`,
    /// `.tmp-<n>`, any ASCII case).
    #[error("the database path cannot name the files of a profile")]
    InvalidPath,
}
