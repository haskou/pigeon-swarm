// SPDX-License-Identifier: AGPL-3.0-only
//! The place checks that the data directory (`data_dir`) and the node key
//! files (`key_files`) share: the owner-only mask, the user the process runs
//! as, the resolution of a path to its canonical parent and final name, and
//! the rule of the parent chain (spec section 4.1, "The node"; ADR 0031
//! section 5.1 rule 4). Each caller maps a refusal to its own error, so this
//! module names neither of them. The parent-chain judge is a pure function
//! over plain values, so a test reaches each half of the rule without a second
//! user on the machine. Unix: the data directory is checked on Linux and
//! macOS; on macOS, where an extended ACL allow entry grants access whatever
//! the mode says, the walk also judges the ACL of each ancestor by a path that
//! is never followed (module `owner_only`).

use std::{
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

/// The permission bits that the group and others must not have on an
/// owner-only place: a key file, a data directory, a key file next to the
/// database (`mode & 0o077 == 0`, ADR 0031 section 5.1 rule 4).
pub(crate) const GROUP_AND_OTHER_BITS: u32 = 0o077;

/// The bits of `st_mode` that are permission, set-id and sticky bits (not the
/// file type): what an error message prints.
pub(crate) const PERMISSION_BITS: u32 = 0o7777;
/// The user id of root, a trusted owner of ancestors and of entries of the
/// data directory.
pub(crate) const ROOT_USER: u32 = 0;
/// The permission bits that let the group or others change an ancestor.
const ANCESTOR_WRITE_BITS: u32 = 0o022;
/// The sticky bit: in such a directory (`/tmp`) a user can only rename or
/// remove what they own, so a place below it cannot be swapped.
const STICKY_BIT: u32 = 0o1000;

/// The user the process runs as (`geteuid`).
pub(crate) fn effective_user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Why a path could not be resolved to its canonical parent and final name.
pub(crate) enum ResolveRefusal {
    /// The path ends in `..` or is a root.
    NoName,
    /// The parent does not exist or cannot be resolved.
    ParentUnresolved(std::io::Error),
}

/// The canonical form of the parent joined with the final name; an empty
/// parent (`data`) is the working directory. The one resolution of a path that
/// the data directory and the key files share: a link of the parent is
/// followed once, the final name is kept as written.
pub(crate) fn resolve_with_canonical_parent(path: &Path) -> Result<PathBuf, ResolveRefusal> {
    let leaf_name = path.file_name().ok_or(ResolveRefusal::NoName)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(ResolveRefusal::ParentUnresolved)?;
    Ok(parent.join(leaf_name))
}

/// Why [`check_ancestors`] refused.
pub(crate) enum AncestorRefusal {
    /// An ancestor could not be inspected.
    Unreadable(std::io::Error),
    /// An ancestor can be changed by a user other than root and `user`.
    Unsafe {
        ancestor: PathBuf,
        owner: u32,
        mode: u32,
    },
    /// On macOS: an ancestor has an extended ACL that grants access or cannot
    /// be read.
    #[cfg(target_os = "macos")]
    ExtendedAcl {
        ancestor: PathBuf,
        reason: crate::AclRefusal,
    },
}

/// Walks `/` down to the parent of `resolved` with `lstat` and refuses the
/// first ancestor that [`judge_ancestor`] refuses, or on macOS whose extended
/// ACL grants access or cannot be read. A safe ancestor can only be
/// changed by root or `user`, so each answer stands against another local
/// user. The one implementation of the parent-chain rule: the data directory
/// and the operator key file both call it.
pub(crate) fn check_ancestors(resolved: &Path, user: u32) -> Result<(), AncestorRefusal> {
    let Some(parent) = resolved.parent() else {
        return Ok(());
    };
    let mut ancestors: Vec<&Path> = parent.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        let metadata = fs::symlink_metadata(ancestor).map_err(AncestorRefusal::Unreadable)?;
        if !judge_ancestor(metadata.uid(), metadata.mode(), user) {
            return Err(AncestorRefusal::Unsafe {
                ancestor: ancestor.to_owned(),
                owner: metadata.uid(),
                mode: metadata.mode() & PERMISSION_BITS,
            });
        }
        #[cfg(target_os = "macos")]
        crate::owner_only::judge_path_no_follow(ancestor).map_err(|reason| {
            AncestorRefusal::ExtendedAcl {
                ancestor: ancestor.to_owned(),
                reason,
            }
        })?;
    }
    Ok(())
}

/// Whether an ancestor is safe: owned by root or `user`, and not writable by
/// group or others unless sticky.
fn judge_ancestor(owner: u32, mode: u32, user: u32) -> bool {
    let trusted_owner = owner == ROOT_USER || owner == user;
    let closed_to_writers = mode & ANCESTOR_WRITE_BITS == 0 || mode & STICKY_BIT != 0;
    trusted_owner && closed_to_writers
}

#[cfg(test)]
mod tests {
    use super::judge_ancestor;

    const USER: u32 = 1000;
    const OTHER: u32 = 1234;

    #[test]
    fn judge_ancestor_accepts_root_and_the_user_and_refuses_another_owner() {
        assert!(judge_ancestor(0, 0o755, USER));
        assert!(judge_ancestor(USER, 0o755, USER));
        assert!(!judge_ancestor(OTHER, 0o755, USER));
    }

    #[test]
    fn judge_ancestor_refuses_a_write_bit_of_the_group_or_others_unless_sticky() {
        assert!(!judge_ancestor(0, 0o775, USER));
        assert!(!judge_ancestor(0, 0o757, USER));
        assert!(judge_ancestor(0, 0o1777, USER));
    }
}
