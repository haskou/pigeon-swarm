// SPDX-License-Identifier: AGPL-3.0-only
//! The profile folder of one instance: made for its owner only and judged
//! before anything is opened in it (`docs/security/desktop-client.md` section
//! 2.5, rule 22).
//!
//! [`crate::start_folder::open`] calls [`prepare`] once, before the client lock,
//! the backends and the window. The judgement is the one of
//! `pigeon-platform` ([`pigeon_platform::data_dir::prepare`]): a missing
//! folder is made with mode `0700` (its parent must exist); a link, a folder
//! that is not the user's or that the group or others can reach, an ancestor
//! that another user can change, and an entry of a foreign user or with a
//! second name are refused and never repaired. The client holds no platform
//! `cfg` and no file call: it keeps the folder the platform resolved, so no
//! later open goes through a link swapped in after the check. The cases of the
//! judgement live with the platform (`data_dir`); this module only wires it.
//!
//! A second instance on the same folder passes here and is refused by the
//! client lock right after it (rule 23); two folders run side by side.

use std::path::{Path, PathBuf};

use pigeon_platform::data_dir::{self, DataDir, DataDirError};
use pigeon_platform::target_gate;
use thiserror::Error;

/// Why the profile folder was refused. The start ends on it before the profile,
/// a backend or the window of the app is opened.
#[derive(Debug, Error)]
pub enum ProfileDirError {
    /// The platform refused the folder. The cause names the folder as it was
    /// typed and what to change.
    #[error("the profile folder was refused")]
    Folder(#[source] DataDirError),
    /// This build may open profiles, but the platform has no judgement of a
    /// folder for its target, so no profile is opened in an unjudged folder.
    #[error("the profile folder cannot be judged on this platform")]
    Unjudged(#[source] DataDirError),
}

/// Makes the folder `typed` for its owner only when it is missing, judges it,
/// and gives the folder the platform resolved.
///
/// The platform judges no folder off unix and answers `Unsupported`. That is
/// taken only on a target that `target_gate` refuses: no profile is opened or
/// made there, so the path goes on as typed and the client lock refuses the
/// target. On a target the gate admits, `Unsupported` is a refusal.
///
/// # Errors
///
/// [`ProfileDirError::Folder`]: the platform refused the folder.
/// [`ProfileDirError::Unjudged`]: the target may open profiles and the
/// platform cannot judge its folders.
pub fn prepare(typed: &Path) -> Result<PathBuf, ProfileDirError> {
    let target_refused = target_gate::clear_this_build().is_err();
    resolved(typed, data_dir::prepare(typed), target_refused)
}

/// The folder to use after the platform judged `typed`, on a target that is
/// refused (`target_refused`) or not.
fn resolved(
    typed: &Path,
    judged: Result<DataDir, DataDirError>,
    target_refused: bool,
) -> Result<PathBuf, ProfileDirError> {
    match judged {
        Ok(folder) => Ok(folder.path().to_owned()),
        Err(DataDirError::Unsupported { .. }) if target_refused => Ok(typed.to_owned()),
        Err(unsupported @ DataDirError::Unsupported { .. }) => {
            Err(ProfileDirError::Unjudged(unsupported))
        }
        Err(refusal) => Err(ProfileDirError::Folder(refusal)),
    }
}

#[cfg(test)]
mod tests;
