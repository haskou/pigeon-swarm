// SPDX-License-Identifier: AGPL-3.0-only
//! The judgement of an opened key file (ADR 0031 section 5.1 rule 4 and section
//! 5.3 rule 6), shared by the operator key reader, the sealed file reader and
//! the settings file reader: one implementation of "what a key file must be",
//! over the facts of the open descriptor. The judges are pure functions over
//! plain values (the facts and the user id), so a test reaches each half of each
//! rule without a second user on the machine. Unix: the settings file is read
//! on Linux and macOS, the node key files on Linux only. On macOS
//! [`judge_opened`] also judges the extended ACL on the same descriptor, last
//! (module `owner_only`); on Linux the mode bits carry every grant.

use std::io;

use pigeon_fsio::key_file::{KeyFileFacts, OpenedKeyFile};
use rustix::io::Errno;

/// The permission bits that the group and others must not have on a key file.
const FORBIDDEN_BITS: u32 = 0o077;

/// Why [`judge_descriptor`] refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DescriptorRefusal {
    /// The descriptor is not a regular file (a pipe, a device, a directory).
    NotRegular,
    /// The file belongs to `owner`, not to the node's user.
    NotOwned { owner: u32 },
    /// The group or others have a permission bit (`mode` holds the bits).
    OpenToOthers { mode: u32 },
    /// The file has `links` names: another name for it may sit in a directory
    /// that the node does not guard.
    HardLinked { links: u64 },
    /// On macOS: the extended ACL of the file grants access, which macOS checks
    /// before the mode bits, or cannot be read.
    #[cfg(target_os = "macos")]
    ExtendedAcl,
}

/// Judges a key file from the facts of its open descriptor, in the order of
/// the ADR: a regular file, owned by `user`, no group or other permission bit,
/// one hard link. The length is the reader's own rule.
pub(super) fn judge_descriptor(facts: &KeyFileFacts, user: u32) -> Result<(), DescriptorRefusal> {
    if !facts.is_regular {
        return Err(DescriptorRefusal::NotRegular);
    }
    if facts.owner != user {
        return Err(DescriptorRefusal::NotOwned { owner: facts.owner });
    }
    if facts.mode & FORBIDDEN_BITS != 0 {
        return Err(DescriptorRefusal::OpenToOthers { mode: facts.mode });
    }
    if facts.links != 1 {
        return Err(DescriptorRefusal::HardLinked { links: facts.links });
    }
    Ok(())
}

/// Judges an opened key file: [`judge_descriptor`] on `facts`, read from
/// `opened`, then on macOS the extended ACL of the same descriptor.
#[cfg_attr(
    not(target_os = "macos"),
    expect(
        unused_variables,
        reason = "the extended ACL is read on macOS only; elsewhere the mode bits carry every grant"
    )
)]
pub(super) fn judge_opened(
    opened: &OpenedKeyFile,
    facts: &KeyFileFacts,
    user: u32,
) -> Result<(), DescriptorRefusal> {
    judge_descriptor(facts, user)?;
    #[cfg(target_os = "macos")]
    crate::owner_only::judge_descriptor(std::os::fd::AsFd::as_fd(opened))
        .map_err(|_refusal| DescriptorRefusal::ExtendedAcl)?;
    Ok(())
}

/// What a failed open of a key file means.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum OpenFailure {
    /// The name is not there (`ENOENT`): the only answer that means "absent".
    Missing,
    /// The final name is a link, also a dangling one (`ELOOP`).
    Link,
    /// Any other failure (`ENOTDIR`, `EACCES`, ...): never read as "absent".
    Other,
}

/// Classifies the error of `open_no_follow` by its operating-system error
/// number; an error without one is [`OpenFailure::Other`].
pub(super) fn classify_open_error(error: &io::Error) -> OpenFailure {
    match error.raw_os_error().map(Errno::from_raw_os_error) {
        Some(Errno::NOENT) => OpenFailure::Missing,
        Some(Errno::LOOP) => OpenFailure::Link,
        _ => OpenFailure::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: u32 = 1000;

    fn facts() -> KeyFileFacts {
        KeyFileFacts {
            is_regular: true,
            owner: USER,
            mode: 0o600,
            links: 1,
            len: 32,
        }
    }

    #[test]
    fn a_regular_owner_only_single_name_file_of_the_user_is_accepted() {
        assert_eq!(judge_descriptor(&facts(), USER), Ok(()));
        let read_only = KeyFileFacts {
            mode: 0o400,
            ..facts()
        };
        assert_eq!(judge_descriptor(&read_only, USER), Ok(()));
    }

    #[test]
    fn a_descriptor_that_is_not_a_regular_file_is_refused() {
        let pipe = KeyFileFacts {
            is_regular: false,
            ..facts()
        };
        assert_eq!(
            judge_descriptor(&pipe, USER),
            Err(DescriptorRefusal::NotRegular)
        );
    }

    #[test]
    fn a_file_of_another_user_is_refused_even_when_root_owns_it() {
        for owner in [0, USER + 1] {
            let foreign = KeyFileFacts { owner, ..facts() };
            assert_eq!(
                judge_descriptor(&foreign, USER),
                Err(DescriptorRefusal::NotOwned { owner })
            );
        }
    }

    #[test]
    fn a_group_bit_and_an_other_bit_are_each_refused_alone() {
        for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
            let open = KeyFileFacts {
                mode: 0o600 | bit,
                ..facts()
            };
            assert_eq!(
                judge_descriptor(&open, USER),
                Err(DescriptorRefusal::OpenToOthers { mode: 0o600 | bit }),
                "{bit:o}"
            );
        }
    }

    #[test]
    fn a_second_name_is_refused_and_a_missing_name_count_is_too() {
        for links in [0, 2, 3] {
            let linked = KeyFileFacts { links, ..facts() };
            assert_eq!(
                judge_descriptor(&linked, USER),
                Err(DescriptorRefusal::HardLinked { links })
            );
        }
    }

    #[test]
    fn the_checks_run_in_the_order_of_the_rule() {
        let everything_wrong = KeyFileFacts {
            is_regular: false,
            owner: USER + 1,
            mode: 0o777,
            links: 2,
            len: 0,
        };
        assert_eq!(
            judge_descriptor(&everything_wrong, USER),
            Err(DescriptorRefusal::NotRegular)
        );
        let foreign_and_open = KeyFileFacts {
            is_regular: true,
            ..everything_wrong
        };
        assert_eq!(
            judge_descriptor(&foreign_and_open, USER),
            Err(DescriptorRefusal::NotOwned { owner: USER + 1 })
        );
        let open_and_linked = KeyFileFacts {
            owner: USER,
            ..foreign_and_open
        };
        assert_eq!(
            judge_descriptor(&open_and_linked, USER),
            Err(DescriptorRefusal::OpenToOthers { mode: 0o777 })
        );
    }

    #[test]
    fn only_enoent_means_missing_and_only_eloop_means_a_link() {
        let of =
            |errno: Errno| classify_open_error(&io::Error::from_raw_os_error(errno.raw_os_error()));
        assert_eq!(of(Errno::NOENT), OpenFailure::Missing);
        assert_eq!(of(Errno::LOOP), OpenFailure::Link);
        for other in [Errno::NOTDIR, Errno::ACCESS, Errno::IO, Errno::NXIO] {
            assert_eq!(of(other), OpenFailure::Other, "{other:?}");
        }
        assert_eq!(
            classify_open_error(&io::Error::from(io::ErrorKind::NotFound)),
            OpenFailure::Other
        );
    }
}
