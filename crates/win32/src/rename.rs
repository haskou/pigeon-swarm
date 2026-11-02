// SPDX-License-Identifier: AGPL-3.0-only
//! The durable rename of a file in three steps: a flush of the source file, `MoveFileExW`
//! with write-through, then a flush of the moved file.
//!
//! `std::fs::rename` on Windows is `MoveFileExW(.., MOVEFILE_REPLACE_EXISTING)`: it returns
//! when the move is in the cache, not on the disk. A profile file whose rename a later step
//! relies on (the old locator is removed, success is reported) needs the move itself on
//! the disk. `MOVEFILE_WRITE_THROUGH` makes `MoveFileExW` "not return until the file is
//! actually moved on the disk" (Win32 documentation of `MoveFileExW`), and
//! `FlushFileBuffers` (the same call as `File::sync_all`) forces the data pages out: on the
//! source first, so the new name never points at data that is still only in the cache when
//! the power fails between the move and the last flush, and on the moved file after.
//!
//! Which flags go to the system is decided here, in portable code with a unit test, so the
//! set is pinned on every target and not only on a Windows machine.
//!
//! The flag set never contains `MOVEFILE_COPY_ALLOWED`: a move across volumes would become a
//! copy followed by a delete, which is not atomic, so a source and a destination on two
//! volumes is an error and never a silent copy.

/// What `durable_rename` does when the destination already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationPolicy {
    /// Replace the destination atomically (`MOVEFILE_REPLACE_EXISTING`): the replacement of
    /// a key file or of a wrap.
    ReplaceExisting,
    /// Never replace: an existing destination fails the call with
    /// `io::ErrorKind::AlreadyExists`, so of several concurrent creators exactly one wins
    /// and the others see that error.
    CreateOnly,
}

/// `MOVEFILE_REPLACE_EXISTING` of `winbase.h`.
pub const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
/// `MOVEFILE_WRITE_THROUGH` of `winbase.h`.
pub const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

/// The `dwFlags` word that `durable_rename` hands to `MoveFileExW` for `policy`:
/// `MOVEFILE_WRITE_THROUGH` always, plus `MOVEFILE_REPLACE_EXISTING` only for
/// [`DestinationPolicy::ReplaceExisting`].
#[must_use]
pub const fn move_file_flags(policy: DestinationPolicy) -> u32 {
    match policy {
        DestinationPolicy::ReplaceExisting => MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING,
        DestinationPolicy::CreateOnly => MOVEFILE_WRITE_THROUGH,
    }
}

#[cfg(windows)]
pub use crate::sys::rename::durable_rename;

#[cfg(test)]
mod tests {
    use super::{
        DestinationPolicy, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, move_file_flags,
    };

    #[test]
    fn the_flag_values_are_the_ones_of_winbase_h() {
        assert_eq!(MOVEFILE_REPLACE_EXISTING, 0x1);
        assert_eq!(MOVEFILE_WRITE_THROUGH, 0x8);
    }

    #[test]
    fn a_replacing_rename_is_write_through_with_replace_existing() {
        assert_eq!(
            move_file_flags(DestinationPolicy::ReplaceExisting),
            0x8 | 0x1
        );
    }

    #[test]
    fn a_create_only_rename_is_write_through_and_never_replaces() {
        let flags = move_file_flags(DestinationPolicy::CreateOnly);
        assert_eq!(flags, 0x8);
        assert_eq!(flags & MOVEFILE_REPLACE_EXISTING, 0);
    }

    #[test]
    fn no_policy_allows_a_copy_across_volumes() {
        const MOVEFILE_COPY_ALLOWED: u32 = 0x2;
        for policy in [
            DestinationPolicy::ReplaceExisting,
            DestinationPolicy::CreateOnly,
        ] {
            assert_eq!(move_file_flags(policy) & MOVEFILE_COPY_ALLOWED, 0);
        }
    }

    #[test]
    fn every_policy_is_write_through() {
        for policy in [
            DestinationPolicy::ReplaceExisting,
            DestinationPolicy::CreateOnly,
        ] {
            assert_eq!(
                move_file_flags(policy) & MOVEFILE_WRITE_THROUGH,
                MOVEFILE_WRITE_THROUGH
            );
        }
    }
}

/// On a Windows target the constants here are compared with the ones of the bindings.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};

    #[test]
    fn the_flag_values_equal_the_constants_of_the_bindings() {
        assert_eq!(
            MOVEFILE_REPLACE_EXISTING,
            windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING
        );
        assert_eq!(
            MOVEFILE_WRITE_THROUGH,
            windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH
        );
    }
}
