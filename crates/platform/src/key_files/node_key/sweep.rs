// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep of the temporaries of the node key files (ADR 0031 section 5.3
//! rule 6): a crash leaves `<node key file>.tmp-<digits>` (an exclusive create
//! that died between its link and the removal of its temporary: the sealed file
//! then has two names) or `node-proof.public.v1.tmp` (a replace that died
//! before its rename). Both hold only bytes of the sealed file or the public
//! proof, are never read and are removed under the lock of the data directory,
//! before the entries check of the data directory runs.
//!
//! The binding rule: the grammar is closed and case-sensitive, the name that is
//! removed is always rebuilt from the kind, the instance and the digits found,
//! never taken from the listing, and an entry outside the grammar is left for
//! the entries check to judge. The digits are never parsed, so no number is too
//! long and leading zeros match.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use pigeon_fsio::barrier::remove_durably;
use rustix::{fs::Dir, io::Errno};

use super::{NodeKeyFile, PROOF_FILE_NAME};
use crate::data_dir::DataDirError;
use crate::key_files::temporaries::{NUMBERED_MARK, numbered_path};
use crate::key_files::temporary_path;

/// The temporary that `entry` is, as a path in `directory`, rebuilt from the
/// closed grammar through the same builders the writers use: `<sealed file
/// name>.tmp-<digits>` or `node-proof.public.v1.tmp`; `None` for every other
/// entry.
pub(super) fn temporary_path_of(directory: &Path, entry: &str) -> Option<PathBuf> {
    let proof = temporary_path(&directory.join(PROOF_FILE_NAME)).ok()?;
    if proof.file_name().and_then(OsStr::to_str) == Some(entry) {
        return Some(proof);
    }
    let (file_name, digits) = entry.split_once(NUMBERED_MARK)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let file = NodeKeyFile::from_file_name(file_name)?;
    let base = temporary_path(&directory.join(file.file_name())).ok()?;
    Some(numbered_path(&base, digits))
}

/// Removes every temporary of a node key file from the directory `leaf` (whose
/// resolved path is `directory`; `path` is the data directory as configured,
/// for the error): the names are listed first and removed after, because a
/// directory changed while it is read may skip entries. Every removal is tried;
/// the first failure is returned after the last attempt.
pub(crate) fn sweep_node_key_temporaries(
    path: &Path,
    leaf: &OwnedFd,
    directory: &Path,
) -> Result<(), DataDirError> {
    let list_error = |errno: Errno| DataDirError::Read {
        path: path.to_owned(),
        source: errno.into(),
    };
    let listing = Dir::read_from(leaf).map_err(list_error)?;
    let mut temporaries = Vec::new();
    for entry in listing {
        let entry = entry.map_err(list_error)?;
        let rebuilt =
            (entry.file_name().to_str().ok()).and_then(|name| temporary_path_of(directory, name));
        temporaries.extend(rebuilt);
    }
    let mut first_failure = None;
    for temporary in temporaries {
        if let Err(source) = remove_durably(&temporary) {
            first_failure.get_or_insert(DataDirError::Sweep {
                path: path.to_owned(),
                entry: entry_name(&temporary),
                source,
            });
        }
    }
    first_failure.map_or(Ok(()), Err)
}

/// The file name of `temporary`, for the error.
fn entry_name(temporary: &Path) -> String {
    temporary
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file name of the temporary `entry` is, which lies in the directory
    /// it is looked up in.
    fn temporary_name(entry: &str) -> Option<String> {
        let directory = Path::new("/data");
        let path = temporary_path_of(directory, entry)?;
        assert_eq!(path.parent(), Some(directory), "{entry}");
        Some(entry_name(&path))
    }

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn every_sealed_name_has_numbered_temporaries_and_the_proof_has_its_fixed_one() {
        for name in [
            "node-secret.public.v1.tmp-0",
            "identity.public.v1.tmp-17",
            "pnet.public.v1.tmp-0007",
            "node-proof.public.v1.tmp",
            "identity.public.v1.tmp-18446744073709551616",
        ] {
            assert_eq!(temporary_name(name).as_deref(), Some(name), "{name}");
        }
        let private = format!("node-secret.{HEX}.v1.tmp-3");
        assert_eq!(temporary_name(&private), Some(private));
    }

    #[test]
    fn names_outside_the_closed_grammar_are_no_temporaries() {
        let upper = HEX.to_uppercase();
        let short = &HEX[..63];
        for name in [
            "node-secret.public.v1",
            "node-secret.public.v1.tmp",
            "node-secret.public.v1.tmp-",
            "node-secret.public.v1.tmp-1a",
            "node-secret.public.v1.tmp-1.2",
            "Node-secret.public.v1.tmp-1",
            "NODE-SECRET.public.v1.tmp-1",
            "node-secret.PUBLIC.v1.tmp-1",
            "node-secret.public.V1.tmp-1",
            "node-secret.public.v1.TMP-1",
            "node-proof.public.v1.tmp-1",
            "node-proof.public.v1.tmp.tmp-1",
            "node-proof.public.v1",
            "node-proof.public.v1.TMP",
            "other.public.v1.tmp-1",
            "node.lock",
            "state.db.tmp-1",
            "../identity.public.v1.tmp-1",
            "x/identity.public.v1.tmp-1",
        ] {
            assert_eq!(temporary_name(name), None, "{name}");
        }
        for instance in [upper.as_str(), short, "", "public/.."] {
            let name = format!("identity.{instance}.v1.tmp-1");
            assert_eq!(temporary_name(&name), None, "{name}");
        }
    }

    #[test]
    fn a_digit_run_of_any_length_matches_and_is_not_parsed() {
        let long = "9".repeat(400);
        let name = format!("identity.public.v1.tmp-{long}");
        assert_eq!(temporary_name(&name), Some(name));
    }
}
