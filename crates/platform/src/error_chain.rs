// SPDX-License-Identifier: AGPL-3.0-only
//! The one text of an error and its causes, for the binaries that print a failure.
//!
//! An error's `Display` names what failed at its own level and its `source` is
//! the cause (the Rust API guidelines). A printer joins the levels with `": "`,
//! so each cause shows once; an error type never repeats its cause in its own
//! text.

use std::error::Error;

/// The text of `error` and, after `": "`, of each error of its `source` chain.
///
/// Carries only what the errors print: none of the error types of this
/// workspace puts a secret in a text.
#[must_use]
pub fn chain_text(error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text.push_str(": ");
        text.push_str(&next.to_string());
        cause = next.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::{error::Error, io, path::PathBuf};

    use super::chain_text;
    use crate::{data_dir::DataDirError, profile_lock::LockError, terminal::TerminalError};

    #[derive(Debug, thiserror::Error)]
    #[error("middle level")]
    struct Middle(#[source] io::Error);

    #[derive(Debug, thiserror::Error)]
    #[error("top level")]
    struct Top(#[source] Middle);

    #[test]
    fn an_error_without_a_cause_prints_its_own_text() {
        assert_eq!(chain_text(&io::Error::other("alone")), "alone");
    }

    #[test]
    fn every_level_of_the_chain_prints_once_in_order() {
        let error = Top(Middle(io::Error::other("root cause")));
        assert_eq!(chain_text(&error), "top level: middle level: root cause");
    }

    fn refused() -> io::Error {
        io::Error::other("refused by the test")
    }

    /// An error of this crate that keeps its cause as `source` names only its
    /// own level in its text, so `chain_text` shows the cause once.
    #[test]
    fn an_error_that_wraps_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
        let path = PathBuf::from("/srv/pigeon");
        let directory_case = "data_dir::tests::the_variants_with_a_cause_name_the_directory_and_leave_the_cause_to_the_source";
        let table: [(String, Box<dyn Error>, &str); 6] = [
            (
                "terminal::tests::a_failed_read_names_itself_and_leaves_its_cause_to_the_source"
                    .to_owned(),
                Box::new(TerminalError::from(refused())),
                "cannot read the input",
            ),
            (
                "profile_lock::tests::an_unusable_lock_file_names_itself_and_leaves_its_cause_to_the_source"
                    .to_owned(),
                Box::new(LockError::Io(refused())),
                "the lock file of the profile could not be used",
            ),
            (
                format!("{directory_case}: parent missing"),
                Box::new(DataDirError::ParentMissing {
                    path: path.clone(),
                    source: refused(),
                }),
                "data directory /srv/pigeon: its parent does not exist or cannot be resolved; create the parent first",
            ),
            (
                format!("{directory_case}: create"),
                Box::new(DataDirError::Create {
                    path: path.clone(),
                    source: refused(),
                }),
                "cannot create the data directory /srv/pigeon",
            ),
            (
                format!("{directory_case}: open"),
                Box::new(DataDirError::Open {
                    path: path.clone(),
                    source: refused(),
                }),
                "cannot open the data directory /srv/pigeon",
            ),
            (
                format!("{directory_case}: read"),
                Box::new(DataDirError::Read {
                    path,
                    source: refused(),
                }),
                "cannot read the data directory /srv/pigeon",
            ),
        ];
        for (case, error, display) in table {
            assert_eq!(error.to_string(), display, "{case}");
            assert_eq!(
                error.source().map(ToString::to_string),
                Some("refused by the test".to_owned()),
                "{case}"
            );
        }
    }
}
