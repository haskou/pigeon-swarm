// SPDX-License-Identifier: AGPL-3.0-only
//! The one mapping of a [`DescriptorRefusal`] to the error of a key-file
//! reader. The operator key reader, the sealed file reader and the owner-only
//! file reader share the judge of the open descriptor (module `descriptor`), so
//! they share this mapping too; each error enum keeps its own variants and messages, which name the
//! fix for its kind of file (`chmod`, `chown`, a new key, a backup).

use std::path::{Path, PathBuf};

use super::descriptor::DescriptorRefusal;
use super::operator_key::OperatorKeyFileError;
use super::owner_only_file::OwnerOnlyReadError;
use super::sealed_file::SealedFileError;

/// The error enum of a key-file reader that reports a refused descriptor: one
/// constructor per variant of [`DescriptorRefusal`], called only by
/// [`refusal_error`].
pub(super) trait RefusedDescriptor {
    /// The descriptor is not a regular file.
    fn not_regular(path: PathBuf) -> Self;
    /// The file belongs to `owner`, not to `user`.
    fn not_owned(path: PathBuf, owner: u32, user: u32) -> Self;
    /// The group or others have a bit of `mode`.
    fn open_to_others(path: PathBuf, mode: u32) -> Self;
    /// The file has `links` names.
    fn hard_linked(path: PathBuf, links: u64) -> Self;
}

/// The error of the reader `E` for `refusal` of the file at `path`, judged
/// for the node's user `user`.
pub(super) fn refusal_error<E: RefusedDescriptor>(
    path: &Path,
    user: u32,
    refusal: DescriptorRefusal,
) -> E {
    let path = path.to_owned();
    match refusal {
        DescriptorRefusal::NotRegular => E::not_regular(path),
        DescriptorRefusal::NotOwned { owner } => E::not_owned(path, owner, user),
        DescriptorRefusal::OpenToOthers { mode } => E::open_to_others(path, mode),
        DescriptorRefusal::HardLinked { links } => E::hard_linked(path, links),
    }
}

impl RefusedDescriptor for OperatorKeyFileError {
    fn not_regular(path: PathBuf) -> Self {
        Self::NotRegular { path }
    }
    fn not_owned(path: PathBuf, owner: u32, user: u32) -> Self {
        Self::NotOwned { path, owner, user }
    }
    fn open_to_others(path: PathBuf, mode: u32) -> Self {
        Self::OpenToOthers { path, mode }
    }
    fn hard_linked(path: PathBuf, links: u64) -> Self {
        Self::HardLinked { path, links }
    }
}

impl RefusedDescriptor for SealedFileError {
    fn not_regular(path: PathBuf) -> Self {
        Self::NotRegular { path }
    }
    fn not_owned(path: PathBuf, owner: u32, user: u32) -> Self {
        Self::NotOwned { path, owner, user }
    }
    fn open_to_others(path: PathBuf, mode: u32) -> Self {
        Self::OpenToOthers { path, mode }
    }
    fn hard_linked(path: PathBuf, links: u64) -> Self {
        Self::HardLinked { path, links }
    }
}

impl RefusedDescriptor for OwnerOnlyReadError {
    fn not_regular(path: PathBuf) -> Self {
        Self::NotRegular { path }
    }
    fn not_owned(path: PathBuf, owner: u32, user: u32) -> Self {
        Self::NotOwned { path, owner, user }
    }
    fn open_to_others(path: PathBuf, mode: u32) -> Self {
        Self::OpenToOthers { path, mode }
    }
    fn hard_linked(path: PathBuf, links: u64) -> Self {
        Self::HardLinked { path, links }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: u32 = 1000;
    const OWNER: u32 = 1234;

    fn path() -> PathBuf {
        PathBuf::from("/srv/pigeon/key.v1")
    }

    fn operator(refusal: DescriptorRefusal) -> OperatorKeyFileError {
        refusal_error(&path(), USER, refusal)
    }

    fn sealed(refusal: DescriptorRefusal) -> SealedFileError {
        refusal_error(&path(), USER, refusal)
    }

    #[test]
    fn not_regular_maps_to_not_regular_of_each_reader_with_the_path() {
        let operator = operator(DescriptorRefusal::NotRegular);
        assert!(
            matches!(&operator, OperatorKeyFileError::NotRegular { path: found } if *found == path()),
            "{operator:?}"
        );
        let sealed = sealed(DescriptorRefusal::NotRegular);
        assert!(
            matches!(&sealed, SealedFileError::NotRegular { path: found } if *found == path()),
            "{sealed:?}"
        );
    }

    #[test]
    fn not_owned_maps_to_not_owned_of_each_reader_with_the_owner_and_the_user_apart() {
        let refusal = || DescriptorRefusal::NotOwned { owner: OWNER };
        let operator = operator(refusal());
        assert!(
            matches!(&operator, OperatorKeyFileError::NotOwned { path: found, owner: OWNER, user: USER } if *found == path()),
            "{operator:?}"
        );
        let sealed = sealed(refusal());
        assert!(
            matches!(&sealed, SealedFileError::NotOwned { path: found, owner: OWNER, user: USER } if *found == path()),
            "{sealed:?}"
        );
    }

    #[test]
    fn open_to_others_maps_to_open_to_others_of_each_reader_with_the_mode() {
        let refusal = || DescriptorRefusal::OpenToOthers { mode: 0o640 };
        let operator = operator(refusal());
        assert!(
            matches!(&operator, OperatorKeyFileError::OpenToOthers { path: found, mode: 0o640 } if *found == path()),
            "{operator:?}"
        );
        let sealed = sealed(refusal());
        assert!(
            matches!(&sealed, SealedFileError::OpenToOthers { path: found, mode: 0o640 } if *found == path()),
            "{sealed:?}"
        );
    }

    #[test]
    fn hard_linked_maps_to_hard_linked_of_each_reader_with_the_link_count() {
        let refusal = || DescriptorRefusal::HardLinked { links: 3 };
        let operator = operator(refusal());
        assert!(
            matches!(&operator, OperatorKeyFileError::HardLinked { path: found, links: 3 } if *found == path()),
            "{operator:?}"
        );
        let sealed = sealed(refusal());
        assert!(
            matches!(&sealed, SealedFileError::HardLinked { path: found, links: 3 } if *found == path()),
            "{sealed:?}"
        );
    }
}
