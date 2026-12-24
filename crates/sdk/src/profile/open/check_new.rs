// SPDX-License-Identifier: AGPL-3.0-only
//! The check that a new profile can be created, which a client runs before it
//! shows a new seed. The checks themselves are `check_first_run` of
//! `pigeon_key_protection::plan`, which owns the selection they end with.

use std::path::Path;

use pigeon_key_protection::plan::check_first_run;

use crate::profile::{Profile, ProfileError, environment::ProfileEnvironment};

impl Profile {
    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file there and
    /// the password passes the set-time checks (ADR 0002 section 2.2), and the
    /// free memory a creation needs is there (ADR 0002 section 2.4.1 step 2).
    /// A client calls it before showing a new seed. It derives no key, reads
    /// free memory and asks the credential store only if it answers (ADR 0008
    /// section 2.3 rule 3).
    ///
    /// The folder is read before the password is judged, and an empty password is
    /// refused before free memory is read or the key store is asked. Bytes that are
    /// not UTF-8 are no password: they are refused before the folder is read.
    ///
    /// # Errors
    /// `AlreadyExists`, `Password` (with the position of a character a new
    /// password cannot hold), `Store`, `Protection`; a refusal for memory is
    /// [`UnlockRefusal::NotEnoughMemory`](crate::profile::UnlockRefusal::NotEnoughMemory)
    /// of [`ProfileError::unlock_refusal`], with its sizes, as at a creation.
    pub fn check_new_in(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
    ) -> Result<(), ProfileError> {
        let environment = environment.environment();
        check_first_run(
            database_path,
            password,
            &environment.ports(),
            environment.first_run_choice(),
        )
        .map_err(|error| ProfileError::from(error).naming_the_refused_character(password))
    }
}
