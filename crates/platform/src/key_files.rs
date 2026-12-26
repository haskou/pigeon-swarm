// SPDX-License-Identifier: AGPL-3.0-only
//! Small private files next to the database: the wrapped root key and the factor locators.
//!
//! They live outside `SQLCipher` because they are needed to open it. None of them is a secret by
//! itself (ADR 0008 section 2.1), but they are kept owner-only and replaced atomically, so a crash
//! never leaves a half-written key file:
//!
//! 1. the new content is written to `<file>.tmp`, created exclusively (`O_CREAT | O_EXCL`) with
//!    mode **0600** on unix;
//! 2. the temporary file is `fsync`ed;
//! 3. it is renamed over `<file>` (atomic on the same file system);
//! 4. the directory is `fsync`ed (unix), so the rename itself is durable.
//!
//! The node key files follow ADR 0031 sections 5.1 to 5.3 and live in the modules `operator_key`
//! (outside the data directory), `sealed_file` and `node_key` (the sealed secrets and the proof
//! inside it); they reuse the create and the replace below.
//!
//! The settings file of the desktop client (`settings_file`) is judged owner-only on every read
//! and replaced the same way; it holds no key material, so no lock binds its write.
//!
//! The exclusive owner-only create (step 1) and steps 2 to 4, the link of an exclusive create and
//! every removal of a key file are the purpose-typed calls of `pigeon_fsio` (`owner_only` and the
//! commits of its one barrier); every mutation of the key files next to the database is bound to
//! the profile lock, every write of a node key file inside the data directory to its `DataDirLock`
//! (the operator key create takes no lock); off unix all of it
//! answers [`io::ErrorKind::Unsupported`] (reasons: ADR 0008 section 2.10).
//!
//! On macOS an extended ACL allow entry grants access whatever the mode says,
//! so the owner-only answers also judge the extended ACL on the same
//! descriptor, the restriction removes it, and a new owner-only file is made
//! only in a folder without an allow entry, which it would inherit (module
//! `owner_only` of this crate). On Linux the mode bits carry every grant.

use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pigeon_fsio::barrier::{SyncedTemporary, link_new, remove_durably, replace};
use pigeon_fsio::owner_only::{self, NewFile};

use crate::AclRefusal;

mod attempt_list;
#[cfg(unix)]
mod descriptor;
#[cfg(test)]
mod error_text_tests;
mod node_key;
#[cfg(any(test, not(unix)))]
pub(crate) mod off_unix;
mod operator_key;
mod owner_only_file;
mod promotion;
mod read;
#[cfg(target_os = "linux")]
mod refusal_error;
mod sealed_file;
mod settings_file;
mod standard_input;
mod target;
mod temporaries;
#[cfg(test)]
mod test_places;
mod user_file;

pub use attempt_list::{
    ATTEMPT_LIST_MAX_LEN, AttemptEntry, AttemptList, AttemptOrigin, MAX_ATTEMPTS,
    MalformedAttemptList, RecordAttemptError, RecordedAttempt, RemoveAnywayError, record_attempt,
    record_superseded_name, remove_attempts_anyway, retire_attempts,
};
#[cfg(target_os = "linux")]
pub(crate) use node_key::sweep_node_key_temporaries;
pub use node_key::{
    InvalidNodeInstanceName, NewNodeKey, NodeInstanceName, NodeKeyFile, NodeKeyRole, NodeKeyTarget,
    PROOF_LEN, create_node_key_file, replace_node_proof,
};
pub use operator_key::{
    OPERATOR_KEY_LEN, OperatorKeyFileError, create_operator_key_file, read_operator_key,
};
pub use owner_only_file::{
    OwnerOnlyCreateError, OwnerOnlyReadError, create_owner_only_file, read_owner_only_bounded,
};
pub use promotion::{StagingPromotion, promote_staging};
pub use read::{ReadError, read_bounded};
pub use sealed_file::{
    CreateNodeKeyError, CreatedOrRead, SEALED_FILE_READ_CAP, SealedFileError,
    create_node_key_or_read, read_node_proof, read_sealed_node_file,
};
pub use settings_file::{
    SETTINGS_FILE_MAX_LEN, SETTINGS_FILE_NAME, SettingsFileError, SettingsUpdateError,
    read_settings_file, update_settings_file,
};
pub use standard_input::{StandardInputError, read_standard_input_bounded};
#[cfg(test)]
pub(crate) use target::every_sibling_file;
pub use target::{KeyFileTarget, SiblingFile, TargetRole};
pub use temporaries::has_temporaries;
#[cfg(unix)]
pub(crate) use temporaries::remove_second_names_of_key_file;
pub use user_file::write_user_file;

#[cfg(not(unix))]
use off_unix::metadata_is_owner_only;
#[cfg(all(not(unix), feature = "test-support"))]
use off_unix::permission_bits_of;

/// How many names of temporary files [`create_new_atomically`] tries before it
/// gives up: each failed try found a file of that name already there (a
/// concurrent caller, or a leftover of a crash).
const MAX_TEMPORARY_ATTEMPTS: u32 = 1024;

/// The next number that names a temporary file of [`create_new_atomically`] in
/// this process. Uniqueness does not rest on it: the exclusive create of the
/// temporary file does, so a name that another process or an earlier crash
/// already used is skipped.
static NEXT_TEMPORARY_NUMBER: AtomicU64 = AtomicU64::new(0);

/// Replaces the file of `target` with `bytes` atomically and durably,
/// owner-only (see the module documentation for the steps).
///
/// The temporaries an earlier crash left (`<file>.tmp`, `<file>.tmp-<n>`) of a
/// key file or a locator are removed first: the rename is the commit, and a
/// numbered one can keep the wrap this write replaces (module `temporaries`).
///
/// # Errors
///
/// Any I/O failure; the file is then unchanged.
pub fn write_atomically(target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
    write_atomically_at(&temporaries::swept_path(target)?, bytes)
}

/// Like [`write_atomically`], but fails with [`io::ErrorKind::AlreadyExists`]
/// when the file of `target` exists (see the private form below for the
/// steps and the guarantees to concurrent callers).
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`], or any I/O failure of the write or the
/// link; the file is then absent or unchanged.
pub fn create_new_atomically(target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
    create_new_atomically_at(&target.into_path()?, bytes)
}

/// Removes the file of `target` and makes the removal durable, the temporaries
/// of a key file or a locator first (module `temporaries`). A missing file is
/// not an error (the removal is the completion of an explicit re-wrap, ADR 0008
/// section 2.10, and may be repeated after a crash).
///
/// # Errors
///
/// Any other I/O failure; after a failure on a temporary the file is kept.
pub fn remove(target: KeyFileTarget<'_>) -> io::Result<()> {
    remove_at(&temporaries::swept_path(target)?)
}

/// [`write_atomically`] on a path: private, so only a lock-bound target
/// reaches it.
fn write_atomically_at(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = write_temporary(path, bytes)?;
    replace(temporary, path)
}

/// [`create_new_atomically`] on a path, private like [`write_atomically_at`]:
/// the complete, synced temporary file is hard-linked to `path` (an
/// exclusive, atomic create) and then removed, through the barrier. For a file
/// that must never be overwritten by mistake, such as the key file of a new
/// profile.
///
/// **Concurrent callers.** Every call writes its own temporary file,
/// `<file>.tmp-<n>`, created exclusively, and removes only that file. Of
/// several callers on one path exactly one link succeeds and the file then
/// holds that caller's bytes; every other caller gets
/// [`io::ErrorKind::AlreadyExists`] and never a missing-file error, because
/// no caller touches the temporary file of another: only a rewrite, a removal or
/// the start of a program on the profile folder sweeps them, and each holds the
/// profile lock, as the target of a create does (the sweep of the data directory
/// holds its `DataDirLock`).
///
/// Needs hard links: FAT and exFAT volumes are **not supported** for the
/// profile directory (the link fails, so creation fails cleanly and nothing
/// is overwritten). The result of the link is what counts: once it
/// succeeded, a temporary file that cannot be removed is left behind and is
/// not an error: the file then has two names, as after a crash between the link
/// and that removal, until [`crate::data_dir::prepare_held`] clears the second
/// one. A crash between the write and the link leaves a temporary that is no
/// name of the file; nothing reads it, and the next rewrite or removal removes
/// it.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`], or any I/O failure of the write or the
/// link; `path` is then absent or unchanged.
fn create_new_atomically_at(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = write_unique_temporary(path, bytes)?;
    link_new(temporary, path)
}

/// Writes `bytes` to a temporary file next to `path` whose name no other
/// caller can hold: `<file>.tmp-<n>` is created exclusively, and a name that
/// exists is skipped, never removed or reused. The file is synced; one that
/// could not be written is removed again. Also the temporary of a file the user
/// names (module `user_file`), which no other caller may hold either.
fn write_unique_temporary(path: &Path, bytes: &[u8]) -> io::Result<SyncedTemporary> {
    let base = temporary_path(path)?;
    #[cfg(target_os = "macos")]
    crate::owner_only::require_no_grant_on_folder_of(&base)?;
    for _ in 0..MAX_TEMPORARY_ATTEMPTS {
        let number = NEXT_TEMPORARY_NUMBER.fetch_add(1, Ordering::Relaxed);
        let temporary = temporaries::numbered_path(&base, &number.to_string());
        match owner_only::create_new(&temporary) {
            Ok(file) => return file.write_and_sync(bytes),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "no free name for a temporary file after many tries",
    ))
}

/// Steps 1 and 2: `<file>.tmp`, exclusive, owner-only, written and synced. A
/// stale `<file>.tmp` of a crash is removed durably first.
fn write_temporary(path: &Path, bytes: &[u8]) -> io::Result<SyncedTemporary> {
    let temporary = temporary_path(path)?;
    #[cfg(target_os = "macos")]
    crate::owner_only::require_no_grant_on_folder_of(&temporary)?;
    remove_durably(&temporary)?;
    owner_only::create_new(&temporary)?.write_and_sync(bytes)
}

/// Creates `path` exclusively (`O_CREAT | O_EXCL`) with mode **0600** on unix
/// and returns the new file, which may later remove only itself. Off unix
/// nothing makes the file owner-only yet, so nothing is created. On macOS a
/// folder with an extended ACL allow entry is refused first. Used by the store
/// for the database file next to the key files.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when `path` exists,
/// [`io::ErrorKind::Unsupported`] off unix,
/// [`io::ErrorKind::PermissionDenied`] for the ACL of the folder on macOS, or
/// any I/O failure; `path` is then absent.
pub fn create_new_private(path: &Path) -> io::Result<NewPrivateFile> {
    #[cfg(target_os = "macos")]
    crate::owner_only::require_no_grant_on_folder_of(path)?;
    owner_only::create_new(path).map(|file| NewPrivateFile { file })
}

/// A file that [`create_new_private`] made: exclusive, owner-only, open for
/// writing. It is either kept ([`NewPrivateFile::into_file`]) or removed, once
/// ([`NewPrivateFile::discard`]); dropping it closes and keeps the file.
#[must_use]
pub struct NewPrivateFile {
    /// The file and the right to remove it.
    file: NewFile,
}

/// Shows no path: the path names the profile.
impl fmt::Debug for NewPrivateFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewPrivateFile")
            .finish_non_exhaustive()
    }
}

impl NewPrivateFile {
    /// Keeps the file: the open handle, and no way left to remove it here.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file.into_file()
    }

    /// Closes the file and removes it: the file this create made, never a file
    /// another creator made at the name later.
    ///
    /// # Errors
    ///
    /// The removal failed; the file may then still be there.
    pub fn discard(self) -> io::Result<()> {
        self.file.discard()
    }
}

/// [`remove`] on a path, private like [`write_atomically_at`]: the removal
/// commit of the barrier.
fn remove_at(path: &Path) -> io::Result<()> {
    remove_durably(path)
}

/// Whether only the owner may read or write `path` (mode `0o077` bits clear
/// on unix; on macOS also no extended ACL allow entry, both read on one open
/// descriptor). Off unix nothing proves it, so there is no answer.
///
/// # Errors
///
/// The file's metadata cannot be read (on macOS: the file cannot be opened);
/// [`io::ErrorKind::Unsupported`] off unix, never `true`.
pub fn is_owner_only(path: &Path) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        Ok(owner_only_refusal(&File::open(path)?)?.is_none())
    }
    #[cfg(not(target_os = "macos"))]
    {
        metadata_is_owner_only(&fs::metadata(path)?)
    }
}

/// Why an open file is not private to its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOwnerOnly {
    /// The group or others have a permission bit on it.
    OpenToOthers,
    /// On macOS: its extended ACL was refused, for this reason.
    ExtendedAcl(AclRefusal),
}

/// Like [`is_owner_only`], for a file that is already open, with the reason of
/// a refusal (`None`: owner-only): the answer is about that file, not about
/// whatever the path names a moment later (the password file of the CLI).
///
/// # Errors
///
/// The file's metadata cannot be read; [`io::ErrorKind::Unsupported`] off
/// unix, never `None`.
pub fn owner_only_refusal(file: &File) -> io::Result<Option<NotOwnerOnly>> {
    if !metadata_is_owner_only(&file.metadata()?)? {
        return Ok(Some(NotOwnerOnly::OpenToOthers));
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsFd as _;
        if let Err(reason) = crate::owner_only::judge_descriptor(file.as_fd()) {
            return Ok(Some(NotOwnerOnly::ExtendedAcl(reason)));
        }
    }
    Ok(None)
}

/// Sets `path` back to owner-only (0600 on unix; on macOS every extended ACL
/// entry is removed too, and the file is judged again on the descriptor that
/// was reset). Called only after a successful unlock (ADR 0008 section 2.10).
///
/// # Errors
///
/// The permissions or the ACL cannot be changed, or nothing shows that the file
/// is closed to others; [`io::ErrorKind::Unsupported`] off unix, never success.
pub fn restrict_to_owner(path: &Path) -> io::Result<()> {
    owner_only::restrict_to_owner(path)?;
    #[cfg(target_os = "macos")]
    crate::owner_only::reset_extended_acl(path)?;
    Ok(())
}

/// The permission bits of `path` (unix); `0o600` where the platform keeps none,
/// so a caller reads one answer on every platform. Test support for the mode
/// tests of `pigeon-store` and `pigeon-sdk`, which must not carry
/// platform cfg themselves (spec section 2.2). Compiled only with the
/// `test-support` feature, which the other crates enable under
/// `[dev-dependencies]` only.
///
/// # Errors
///
/// The file's metadata cannot be read.
#[cfg(feature = "test-support")]
pub fn permission_bits(path: &Path) -> io::Result<u32> {
    fs::metadata(path).map(|metadata| permission_bits_of(&metadata))
}

/// Widens `path` so the group and others may read it, for the tests that check a
/// wide key file is reported and then tightened. Returns `false` off unix,
/// where the platform keeps no permission bits: such a build has nothing to
/// widen (and creates no key file at all). Compiled only with the
/// `test-support` feature, like [`permission_bits`].
///
/// # Errors
///
/// The file's permissions cannot be read or changed.
#[cfg(feature = "test-support")]
pub fn widen_permission_bits(path: &Path) -> io::Result<bool> {
    widen(path)
}

/// `<file>.tmp` next to `path`; a path without a file name (`..`, `/`) is
/// refused instead of writing a file called `.tmp`.
fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a key file path needs a file name",
        ));
    };
    let mut name = file_name.to_os_string();
    name.push(".tmp");
    Ok(path.with_file_name(name))
}

/// The mode the mode tests widen a key file to: readable by the group and by
/// others.
#[cfg(any(all(test, unix), feature = "test-support"))]
const WIDENED_MODE: u32 = 0o644;
/// No permission bit.
#[cfg(unix)]
const NO_BITS: u32 = 0;
/// Every permission bit of a file (unix), so a reported mode names the bits the
/// owner, the group and others have.
#[cfg(all(unix, feature = "test-support"))]
const ALL_PERMISSION_BITS: u32 = 0o777;

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one fallible signature on every platform: off unix the answer is `Unsupported`"
)]
fn metadata_is_owner_only(metadata: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::place_check::GROUP_AND_OTHER_BITS;
    Ok(metadata.permissions().mode() & GROUP_AND_OTHER_BITS == NO_BITS)
}

#[cfg(all(unix, feature = "test-support"))]
fn permission_bits_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & ALL_PERMISSION_BITS
}

/// Widens `path` to [`WIDENED_MODE`]; `false` where the platform keeps no
/// permission bits.
#[cfg(any(all(test, unix), feature = "test-support"))]
fn widen(path: &Path) -> io::Result<bool> {
    owner_only::set_mode_for_a_test(path, WIDENED_MODE)
}

#[cfg(test)]
mod create_race_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile_lock::ProfileLock;

    #[test]
    fn a_written_file_reads_back_and_leaves_no_temporary() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"first").expect("write");
        write_atomically_at(&path, b"second").expect("replace");
        assert_eq!(read_bounded(&path, 4096).expect("read"), b"second");
        assert!(!temporary_path(&path).expect("named").exists());
    }

    /// A new private file shows no path, a kept one stays at its name and a
    /// discarded one is gone.
    #[cfg(unix)]
    #[test]
    fn a_new_private_file_is_kept_or_discarded_and_shows_no_path() {
        let directory = tempfile::tempdir().expect("tempdir");
        let kept = directory.path().join("profile.db.creating");
        let discarded = directory.path().join("profile.db.locator-00");
        let new_file = create_new_private(&kept).expect("create");
        assert_eq!(format!("{new_file:?}"), "NewPrivateFile { .. }");
        drop(new_file.into_file());
        create_new_private(&discarded)
            .expect("create")
            .discard()
            .expect("discard");
        assert!(kept.exists());
        assert!(!discarded.exists());
    }

    /// The test-support widening opens a written key file to the group and
    /// others: it answers `true` and the file is no longer owner-only. Compiled
    /// in every unit test build, so `widen` is tested without the
    /// feature.
    #[cfg(unix)]
    #[test]
    fn widening_a_written_key_file_opens_it_to_the_group_and_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");
        assert!(is_owner_only(&path).expect("mode"));

        assert!(widen(&path).expect("widened"));

        assert!(!is_owner_only(&path).expect("mode"));
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, WIDENED_MODE);
    }

    /// The rename is durable only once its
    /// directory is synced, so a directory that cannot be opened for the sync
    /// fails the write. Mode 0o300 lets the temporary be created and renamed
    /// but refuses the read-only open of the directory. Root opens a directory
    /// of any mode, so the test asserts it is not running as root instead of
    /// skipping: it can never pass without proving the sync.
    #[cfg(unix)]
    #[test]
    fn a_write_whose_directory_cannot_be_synced_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.t1-attempts");
        pigeon_test_support::files::set_permissions(
            directory.path(),
            fs::Permissions::from_mode(0o300),
        )
        .expect("chmod");
        let mode_binds = fs::read_dir(directory.path()).is_err();
        let written = write_atomically_at(&path, b"list");
        // Restored before any assertion, so the temporary directory is removed.
        pigeon_test_support::files::set_permissions(
            directory.path(),
            fs::Permissions::from_mode(0o700),
        )
        .expect("chmod back");

        assert!(
            mode_binds,
            "run as a user the directory mode binds, not root"
        );
        assert_eq!(
            written
                .expect_err("the sync cannot open the directory")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_key_file_is_created_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.locator-01");
        write_atomically_at(&path, b"locator").expect("write");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[cfg(unix)]
    #[test]
    fn a_widened_mode_is_reported_and_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"x").expect("write");
        pigeon_test_support::files::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert!(!is_owner_only(&path).expect("mode"));
        restrict_to_owner(&path).expect("restrict");
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[cfg(unix)]
    #[test]
    fn an_open_file_reports_its_own_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("password");
        pigeon_test_support::files::write(&path, b"x").expect("write");
        let open = Some(NotOwnerOnly::OpenToOthers);
        for (mode, refusal) in [(0o600, None), (0o400, None), (0o640, open), (0o604, open)] {
            pigeon_test_support::files::set_permissions(&path, fs::Permissions::from_mode(mode))
                .expect("chmod");
            let file = File::open(&path).expect("open");
            assert_eq!(
                owner_only_refusal(&file).expect("mode"),
                refusal,
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_stale_temporary_from_a_crash_does_not_block_the_next_write() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        pigeon_test_support::files::write(temporary_path(&path).expect("named"), b"half written")
            .expect("plant");
        write_atomically_at(&path, b"complete").expect("write");
        assert_eq!(read_bounded(&path, 64).expect("read"), b"complete");
    }

    #[test]
    fn reads_are_capped_and_missing_files_are_told_apart() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("big");
        pigeon_test_support::files::write(&path, vec![7_u8; 4097]).expect("write");
        assert!(matches!(
            read_bounded(&path, 4096),
            Err(ReadError::TooLarge)
        ));
        assert_eq!(read_bounded(&path, 4097).expect("at the cap").len(), 4097);
        let missing = directory.path().join("missing");
        assert!(matches!(
            read_bounded(&missing, 10),
            Err(ReadError::NotFound)
        ));
    }

    #[test]
    fn removing_twice_is_fine() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.locator-10");
        write_atomically_at(&path, b"x").expect("write");
        remove_at(&path).expect("remove");
        remove_at(&path).expect("remove again");
        assert!(!path.exists());
    }

    #[test]
    fn create_new_refuses_an_existing_file_and_leaves_it_unchanged() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        create_new_atomically_at(&path, b"first").expect("create");
        let error = create_new_atomically_at(&path, b"second").expect_err("exists");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read_bounded(&path, 64).expect("read"), b"first");
        assert!(!temporary_path(&path).expect("named").exists());
        assert!(is_owner_only(&path).expect("mode"));
    }

    #[test]
    fn the_mutators_act_on_the_file_their_target_names() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        let key_file = directory.path().join("profile.db.rootkey");
        let mut lock = ProfileLock::acquire(&database).expect("lock");

        create_new_atomically(lock.sibling_target(SiblingFile::KeyFile), b"first").expect("create");
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"first");
        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"second").expect("replace");
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"second");
        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");
        assert!(!key_file.exists());
    }

    /// Every name of a profile `<dir>/profilex`: the database, the lock
    /// sidecar, every sibling file, and each with `.tmp` and `.tmp-7`.
    fn populate_profilex(directory: &Path) {
        let mut tails = vec![String::new(), ".lock".to_owned()];
        tails.extend(
            target::every_sibling_file()
                .into_iter()
                .map(SiblingFile::suffix),
        );
        for tail in tails {
            for temporary in ["", ".tmp", ".tmp-7"] {
                let name = format!("profilex{tail}{temporary}");
                pigeon_test_support::files::write(directory.join(name), b"victim")
                    .expect("victim file");
            }
        }
    }

    fn listing_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
        let mut listing: Vec<(String, Vec<u8>)> = fs::read_dir(directory)
            .expect("list")
            .map(|entry| {
                let entry = entry.expect("entry");
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, fs::read(entry.path()).expect("read"))
            })
            .filter(|(name, _)| name.starts_with("profilex"))
            .collect();
        listing.sort();
        listing
    }

    /// Every target the lock of
    /// `<dir>/profile` can mint, written and removed, leaves every file of the
    /// fully populated profile `<dir>/profilex` beside it as it was.
    #[test]
    fn every_target_of_one_profile_leaves_a_populated_neighbour_untouched() {
        let directory = tempfile::tempdir().expect("tempdir");
        populate_profilex(directory.path());
        let before = listing_of(directory.path());
        let mut lock = ProfileLock::acquire(&directory.path().join("profile")).expect("lock");

        for file in target::every_sibling_file() {
            if file == SiblingFile::AttemptList {
                let prepared = crate::keystore::PreparedLocator::for_tests(
                    crate::keystore::KeyLocator::new(b"mine".to_vec()),
                );
                let attempt = record_attempt(lock.sibling_target(file), prepared).expect("record");
                drop(attempt);
                let mine = [crate::keystore::KeyLocator::new(b"mine".to_vec())];
                retire_attempts(lock.sibling_target(file), &mine).expect("retire");
                continue;
            }
            write_atomically(lock.sibling_target(file), b"mine").expect("write");
            remove(lock.sibling_target(file)).expect("remove");
        }
        remove(lock.database_target()).expect("remove the database");

        assert_eq!(listing_of(directory.path()), before);
    }

    #[test]
    fn the_database_target_removes_the_database_and_leaves_the_lock_sidecar() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        pigeon_test_support::files::write(&database, b"database").expect("database file");
        let mut lock = ProfileLock::acquire(&database).expect("lock");

        remove(lock.database_target()).expect("remove");

        assert!(!database.exists());
        assert!(directory.path().join("profile.db.lock").exists());
    }

    #[test]
    fn a_path_without_a_file_name_is_refused() {
        for path in [Path::new(".."), Path::new("/")] {
            let error = write_atomically_at(path, b"x").expect_err("no file name");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }
}
