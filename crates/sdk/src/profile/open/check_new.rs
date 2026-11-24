// SPDX-License-Identifier: AGPL-3.0-only
//! The check that a new profile can be created, which a client runs before it
//! shows a new seed. The checks themselves are `check_first_run` of
//! `key_protection::plan`, which owns the selection they end with.

use std::path::Path;

use crate::profile::{
    Profile, ProfileError,
    environment::DraftEnvironment,
    key_protection::{FirstRunChoice, check_first_run},
};

impl Profile {
    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file is there
    /// yet and the password passes the set-time checks of ADR 0002 section 2.2.
    ///
    /// A client calls this before it shows a new seed, so the user does not
    /// write down a seed that no profile can then hold. It derives no key, and
    /// asks the OS credential store only whether it answers (ADR 0008 section
    /// 2.3 rule 3): one that cannot answer now refuses, as the creation would
    /// ([`Profile::check_new_with_choice`] takes the password-only choice).
    ///
    /// # Errors
    /// [`ProfileError::AlreadyExists`] when a key file or a database file is
    /// there; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be set; [`ProfileError::Store`] for a path
    /// without a file name or an unreadable key file; [`ProfileError::Protection`]
    /// with a temporary factor error for a store that cannot answer now.
    pub fn check_new(database_path: &Path, password: &[u8]) -> Result<(), ProfileError> {
        Self::check_new_with_choice(database_path, password, FirstRunChoice::FollowSelection)
    }

    /// As [`Profile::check_new`], with the caller's first-run choice: the check
    /// also asks the OS credential store whether it answers (ADR 0008 section
    /// 2.3 rule 3), so a client that follows the selection refuses before it
    /// shows a seed, and one that took the password-only choice goes on.
    ///
    /// # Errors
    /// As [`Profile::check_new`], and [`ProfileError::Protection`] with a
    /// temporary factor error when the store cannot answer now and `choice`
    /// follows the selection (show the retry text of ADR 0008 section 2.3 rule
    /// 1, [`ProfileError::key_store_class`]).
    pub fn check_new_with_choice(
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
    ) -> Result<(), ProfileError> {
        Self::check_new_with_choice_in(
            database_path,
            password,
            choice,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::check_new_with_choice`], in `environment`: a key file
    /// already at `database_path` is read at the Argon2id cost of
    /// `environment` (as [`Profile::open_or_create_in`]), and the T1 store
    /// asked is the one of `environment`.
    ///
    /// # Errors
    /// As [`Profile::check_new_with_choice`]. At the product cost
    /// ([`KdfCost::PRODUCTION`](pigeon_crypto::kdf::cost::KdfCost::PRODUCTION))
    /// a key file written at the test cost is refused as a malformed key file
    /// ([`ProfileError::Store`]).
    pub fn check_new_with_choice_in(
        database_path: &Path,
        password: &[u8],
        choice: FirstRunChoice,
        environment: &DraftEnvironment,
    ) -> Result<(), ProfileError> {
        check_first_run(database_path, password, environment.environment(), choice)
    }
}
