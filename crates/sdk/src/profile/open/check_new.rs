// SPDX-License-Identifier: AGPL-3.0-only
//! The check that a new profile can be created, which a client runs before it
//! shows a new seed. The checks themselves are `check_first_run` of
//! `key_protection::plan`, which owns the selection they end with.

use std::path::Path;

use crate::profile::{
    Profile, ProfileError, environment::DraftEnvironment, key_protection::check_first_run,
};

impl Profile {
    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file is there
    /// yet and the password passes the set-time checks of ADR 0002 section 2.2.
    ///
    /// A client calls this before it shows a new seed, so the user does not
    /// write down a seed that no profile can then hold. It derives no key, and
    /// asks the OS credential store only whether it answers (ADR 0008 section
    /// 2.3 rule 3): one that cannot answer now refuses, as the creation would,
    /// unless `environment` carries the password-only choice
    /// ([`DraftEnvironment::with_first_run_choice`]); the choice of the check
    /// and the one of the creation must be the same. A key file already at
    /// `database_path` is read at the Argon2id cost of `environment` (as
    /// [`Profile::open_or_create_in`]), and the T1 store asked is the one of
    /// `environment`.
    ///
    /// # Errors
    /// [`ProfileError::AlreadyExists`] when a key file or a database file is
    /// there; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be set; [`ProfileError::Store`] for a path
    /// without a file name or an unreadable key file (at the product cost
    /// ([`KdfCost::PRODUCTION`](pigeon_crypto::kdf::cost::KdfCost::PRODUCTION))
    /// a key file written at the test cost is refused as malformed);
    /// [`ProfileError::Protection`] with a temporary factor error when the
    /// store cannot answer now and the choice follows the selection (show the
    /// retry text of ADR 0008 section 2.3 rule 1,
    /// [`ProfileError::key_store_class`]).
    pub fn check_new_in(
        database_path: &Path,
        password: &[u8],
        environment: &DraftEnvironment,
    ) -> Result<(), ProfileError> {
        let environment = environment.environment();
        check_first_run(
            database_path,
            password,
            environment,
            environment.first_run_choice(),
        )
    }
}
