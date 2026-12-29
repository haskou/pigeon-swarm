// SPDX-License-Identifier: AGPL-3.0-only
//! The one mapping of a [`DescriptorRefusal`] to the error of a key-file
//! reader. The operator key reader, the sealed file reader, the owner-only
//! file reader and the settings file reader share the judge of the open
//! descriptor (module `descriptor`), so they share this mapping too; each error
//! enum keeps its own variants and messages, which name the fix for its kind of
//! file (`chmod`, `chown`, a new key, a backup). Only the settings file is read
//! on macOS too, so only its error has the access list.

use std::path::{Path, PathBuf};

use super::descriptor::DescriptorRefusal;
#[cfg(target_os = "linux")]
use super::operator_key::OperatorKeyFileError;
#[cfg(target_os = "linux")]
use super::owner_only_file::OwnerOnlyReadError;
#[cfg(target_os = "linux")]
use super::sealed_file::SealedFileError;
use super::settings_file::SettingsFileError;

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
    /// The extended ACL of the file was refused for `reason`.
    #[cfg(target_os = "macos")]
    fn extended_acl(path: PathBuf, reason: crate::AclRefusal) -> Self;
}

/// The error of the reader `E` for `refusal` of the file at `path`, judged
/// for the user `user` of this process.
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
        #[cfg(target_os = "macos")]
        DescriptorRefusal::ExtendedAcl(reason) => E::extended_acl(path, reason),
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

/// Its messages say "the settings file" and no path: there is one per profile.
impl RefusedDescriptor for SettingsFileError {
    fn not_regular(_path: PathBuf) -> Self {
        Self::NotRegular
    }
    fn not_owned(_path: PathBuf, owner: u32, user: u32) -> Self {
        Self::NotOwned { owner, user }
    }
    fn open_to_others(_path: PathBuf, mode: u32) -> Self {
        Self::OpenToOthers { mode }
    }
    fn hard_linked(_path: PathBuf, links: u64) -> Self {
        Self::HardLinked { links }
    }
    #[cfg(target_os = "macos")]
    fn extended_acl(_path: PathBuf, reason: crate::AclRefusal) -> Self {
        Self::ExtendedAcl { reason }
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    fn settings(refusal: DescriptorRefusal) -> SettingsFileError {
        refusal_error(Path::new("/home/user/settings.toml"), 1000, refusal)
    }

    #[test]
    fn every_refusal_maps_to_the_settings_error_of_the_same_name() {
        let error = settings(DescriptorRefusal::NotRegular);
        assert!(matches!(error, SettingsFileError::NotRegular), "{error:?}");
        let error = settings(DescriptorRefusal::NotOwned { owner: 1234 });
        assert!(
            matches!(
                error,
                SettingsFileError::NotOwned {
                    owner: 1234,
                    user: 1000
                }
            ),
            "{error:?}"
        );
        let error = settings(DescriptorRefusal::OpenToOthers { mode: 0o640 });
        assert!(
            matches!(error, SettingsFileError::OpenToOthers { mode: 0o640 }),
            "{error:?}"
        );
        let error = settings(DescriptorRefusal::HardLinked { links: 3 });
        assert!(
            matches!(error, SettingsFileError::HardLinked { links: 3 }),
            "{error:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_refused_access_list_keeps_its_reason() {
        use crate::AclRefusal;
        for reason in [AclRefusal::GrantsAccess, AclRefusal::Unreadable] {
            let error = settings(DescriptorRefusal::ExtendedAcl(reason));
            assert!(
                matches!(error, SettingsFileError::ExtendedAcl { reason: found } if found == reason),
                "{error:?}"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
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

    fn owner_only(refusal: DescriptorRefusal) -> OwnerOnlyReadError {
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
        let owner_only = owner_only(DescriptorRefusal::NotRegular);
        assert!(
            matches!(&owner_only, OwnerOnlyReadError::NotRegular { path: found } if *found == path()),
            "{owner_only:?}"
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
        let owner_only = owner_only(refusal());
        assert!(
            matches!(&owner_only, OwnerOnlyReadError::NotOwned { path: found, owner: OWNER, user: USER } if *found == path()),
            "{owner_only:?}"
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
        let owner_only = owner_only(refusal());
        assert!(
            matches!(&owner_only, OwnerOnlyReadError::OpenToOthers { path: found, mode: 0o640 } if *found == path()),
            "{owner_only:?}"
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
        let owner_only = owner_only(refusal());
        assert!(
            matches!(&owner_only, OwnerOnlyReadError::HardLinked { path: found, links: 3 } if *found == path()),
            "{owner_only:?}"
        );
    }
}
